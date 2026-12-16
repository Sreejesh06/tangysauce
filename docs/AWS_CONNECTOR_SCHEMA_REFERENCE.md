# AWS Connector Discovery & Schema Reference

> Read-only AWS AI-SPM & Agentic Runtime Governance collector surface (`connector/collectors/aws/`).  
> Security rules: env var **names only** (values discarded), S3 **metadata/encryption/tags only** (no object reads), and Bedrock/AgentCore instructions **SHA-256 hashed** (`prompts_ref`).

| Service | Status | Fields we keep | How we get it |
| :--- | :--- | :--- | :--- |
| **Bedrock Foundation Models & Provisioned Throughput** | Live | `model_id`, `provider`, `region`, `name`, `arn`, `model_arn`, `status`, `model_units` | `boto3("bedrock")`: `list_foundation_models`, `list_provisioned_model_throughputs` |
| **Bedrock Guardrails & Invocation Logging** | Live | `id`, `arn`, `name`, `status`, `region`, `enabled`, `destinations` (`cloudWatchConfig`, `s3Config`) | `boto3("bedrock")`: `list_guardrails`, `get_model_invocation_logging_configuration` |
| **Bedrock Knowledge Bases & Data Sources** | Live | `id`, `name`, `status`, `region`, `bucket_names` (S3 bucket names only, no objects) | `boto3("bedrock-agent")`: `list_knowledge_bases`, `list_data_sources`, `get_data_source` |
| **Bedrock Agents** | Live | `id`, `name`, `arn`, `region`, `status`, `foundation_model`, `role_arn`, `guardrail_id`, `has_guardrail`, `prompts_ref` (SHA-256 hash only), `action_groups`, `knowledge_bases`, `created_at`, `updated_at` | `boto3("bedrock-agent")`: `list_agents`, `get_agent`, `list_agent_action_groups`, `list_agent_knowledge_bases` |
| **Bedrock AgentCore (Runtimes, Gateways, Memories, Workload Identities, Policy Engines)** | Live | `id`, `name`, `arn`, `region`, `status`, `role_arn`, `network_mode`, `protocol`, `authorizer`, `env_var_names` (names only), `prompts_ref` (SHA-256), `policy_engine_arn`, `tags` | `boto3("bedrock-agentcore-control")`: `list_agent_runtimes`, `get_agent_runtime`, `list_gateways`, `get_gateway`, `list_memories`, `list_workload_identities`, `list_policy_engines`, `list_tags_for_resource` |
| **SageMaker Endpoints & Models** | Live | `name`, `arn`, `region`, `status`, `endpoint_config`, `kms_key_id`, `encrypted`, `data_capture_enabled`, `models`, `created_at`, `updated_at`, `tags` | `boto3("sagemaker")`: `list_endpoints`, `describe_endpoint`, `describe_endpoint_config`, `list_models`, `list_tags` |
| **SageMaker Notebooks, Jobs, Pipelines, Domains & Model Package Groups** | Live | `name`, `arn`, `region`, `status`, `role_arn`, `direct_internet_access`, `kms_key_id`, `vpc_subnet_id`, `model_package_groups`, `model_approval_status`, `monitoring_schedules`, `lineage` | `boto3("sagemaker")`: `list_notebook_instances`, `describe_notebook_instance`, `list_training_jobs`, `list_processing_jobs`, `list_pipelines`, `list_domains`, `list_model_package_groups`, `list_model_packages`, `list_monitoring_schedules`, `query_lineage` |
| **Lambda, EC2, ECS & EKS Compute** | Live | `name`, `id`, `arn`, `region`, `runtime`, `role_arn`, `env_var_names` (names only), `secret_names` (names only), `vpc_id`, `subnet_ids`, `security_group_ids`, `function_url_auth_type`, `endpoint_public_access`, `tags` | `boto3("lambda")`: `list_functions`, `list_tags`, `get_function_url_config`; `boto3("ec2")`: `describe_instances`; `boto3("ecs")`: `list_clusters`, `list_services`, `describe_services`, `describe_task_definition`; `boto3("eks")`: `list_clusters`, `describe_cluster` |
| **Managed AI Services (Comprehend, Rekognition, Textract, Transcribe, Translate, Polly, Lex V2, Kendra, Personalize, Fraud Detector)** | Live | `service`, `resource_type`, `name`, `arn`, `id`, `region`, `status`, `created_at`, `tags` | `comprehend:list_*`, `rekognition:describe_projects`, `textract:list_adapters`, `transcribe:list_language_models`, `translate:list_terminologies`, `polly:list_lexicons`, `lexv2-models:list_bots`, `kendra:list_indices`, `personalize:list_dataset_groups`, `frauddetector:get_detectors` |
| **Amazon Q & AWS Marketplace** | Live | `id`, `name`, `arn`, `region`, `status`, `role_arn`, `identity_type`, `kms_key`, `indices_count`, `data_sources`, `agreement_id`, `product_id` | `boto3("qbusiness")`: `list_applications`, `get_application`, `list_indices`, `list_data_sources`; `sso-admin:list_instances`; `marketplace-agreement:search_agreements` |
| **VPC Network, ENIs, Flow Logs, DNS & Firewalls** | Live | `vpcs_count`, `enis_count`, `eni_correlations`, `security_groups` (`open_egress`, `open_ingress`), `vpc_endpoints` (`ai_service`, `policy` summary), `nat_gateways`, `dns_firewall`, `web_acls`, `guardduty_findings` | `ec2`: `describe_vpcs`, `describe_route_tables`, `describe_network_acls`, `describe_network_interfaces`, `describe_flow_logs`, `describe_security_groups`, `describe_vpc_endpoints`, `describe_nat_gateways`; `route53resolver`: `list_resolver_query_log_configs`, `list_firewall_rule_groups`; `network-firewall`: `list_firewalls`; `wafv2`: `list_web_acls`; `guardduty`: `list_detectors`, `list_findings` |
| **CloudWatch Logs, Metrics & CloudTrail** | Live | `log_groups`, `bedrock_invocation_log`, `agent_tool_execution_log`, `metric_series` (`AWS/BedrockAgentCore`, `AWS/SageMaker`), `trails`, `audit_feed` | `logs`: `describe_log_groups`, `filter_log_events`, `start_query`; `cloudwatch`: `get_metric_data`; `cloudtrail`: `describe_trails`, `get_trail_status`, `lookup_events` |
| **AWS Organizations Multi-Account & IaC** | Opt-in | `account_id`, `name`, `status`, `iac_matches`, `shadow_assets` | `organizations:list_accounts` + `sts:assume_role` (requires `ExternalId`, `AWS_ORG_ENABLED=true`); local Terraform/CFN/CDK `iac_scanner.py` |
| **EventBridge Real-Time Events & CNAPP/SIEM Alerts** | Opt-in | `source`, `detail_type`, `provisional`, `verified`, `cnapp_crosscheck`, `telemetry_assurance`, `quarantine_mode` (`off`/`dry_run`/`enforce`) | `POST /api/aws/events` (`AWS_EVENT_TOKEN`), `POST /api/integrations/alerts` (`AWS_ALERT_TOKEN`), `AWS_CNAPP_*` / `AWS_SIEM_*` adapters |

---

## Step-by-Step Pipeline: Discovery, Network Deep Dive, Agent Analysis & Controls

### Step 1 — Identity Verification & Read-Only Control-Plane Discovery
1. **Session & Scope (`auth.py`, `identity.py`, `organization.py`):**
   - `AWSSessionManager` authenticates via `AWS_PROFILE` / default chain, or cross-account `sts:AssumeRole` with **required `ExternalId`**.
   - If `AWS_ORG_ENABLED=true`, `organizations:ListAccounts` enumerates active member accounts and assumes `AWS_ORG_ROLE_NAME` into each.
   - `identity.py` records `Account`, `CallerArn`, attached policies, and `permission_errors` (never aborts on `AccessDenied`).
2. **AI & Compute Enumeration (`aws_discovery.py`, `agentcore_discovery.py`, `managed_ai_discovery.py`):**
   - **Bedrock & AgentCore:** Enumerates foundation models, provisioned throughputs, guardrails, `GetModelInvocationLoggingConfiguration`, knowledge bases (S3 bucket names only), classic Bedrock Agents (`instructions` hashed via SHA-256 into `prompts_ref`), and `bedrock-agentcore-control` (`runtimes`, `gateways`, `memories`, `workload_identities`, `policy_engines`).
   - **SageMaker:** Enumerates endpoints, endpoint configs (`KmsKeyId`, `DataCaptureConfig.EnableCapture`), models, notebooks (`DirectInternetAccess`, KMS, VPC subnet), training/processing jobs, pipelines, domains, model package groups/approval status, monitoring schedules, and lineage.
   - **Compute & Managed AI:** Enumerates Lambda, EC2, ECS, EKS (env var **names only**), Managed AI (`Comprehend`, `Rekognition`, `Textract`, `Transcribe`, `Translate`, `Polly`, `Lex V2`, `Kendra`, `Personalize`, `Fraud Detector`), Amazon Q (`qbusiness`, `sso-admin`), and Marketplace agreements.
3. **IaC Cross-Check (`iac_scanner.py`):** Compares local Terraform / CloudFormation / CDK declarations against live discovered resources to flag unmanaged/shadow assets.

### Step 2 — Application Telemetry, Metrics & Audit Mining
1. **CloudWatch Logs & Insights (`logs_miner.py`):** Queries log groups via `filter_log_events` and `StartQuery` for `bedrock_invocation` and `agent_tool_execution_log` signals, tracking checkpoints so events aren't re-scanned redundantly.
2. **CloudWatch Metrics (`metrics_miner.py`):** Calls `cloudwatch:GetMetricData` for `AWS/BedrockAgentCore`, `AWS/SageMaker`, and Managed AI namespaces (invocation counts, latencies, errors).
3. **CloudTrail Audit (`logs_miner.py`):** Calls `cloudtrail:LookupEvents` for `InvokeModel`, `InvokeAgent`, `InvokeEndpoint`, and control-plane mutations, attributing events strictly by explicit role/agent IDs.

### Step 3 — Network-Level Deep Inspection & Attribution (`network_miner.py`, `network_controls_discovery.py`)
1. **Topology & Control-Plane Map:**
   - Pulls `DescribeVpcs`, `DescribeRouteTables`, `DescribeNetworkAcls`, `DescribeNetworkInterfaces` (ENIs), `DescribeSecurityGroups` (`open_egress` / `open_ingress`), `DescribeVpcEndpoints` (flags AI service endpoints for Bedrock/SageMaker/AgentCore and summarizes policy as `allow_all` vs `restricted`), `DescribeNatGateways`, `route53resolver:ListFirewallRuleGroups`, `wafv2:ListWebACLs`, and `guardduty:ListFindings`.
2. **Log Discovery & Parsing:**
   - Discovers active log groups via `ec2:DescribeFlowLogs`, `route53resolver:ListResolverQueryLogConfigs`, and `network-firewall:DescribeLoggingConfiguration`.
   - Parses **VPC Flow Logs**, **Route 53 Resolver DNS query logs**, and **AWS Network Firewall logs** into unified `NetworkObservation` records.
3. **DNS-to-Flow Join & External AI Classification:**
   - `join_dns_to_flows` correlates resolved IPs from DNS queries to outbound `:443` VPC Flow / NFW records.
   - `match_provider` matches domains/SNIs against known AI providers (`api.openai.com`, `api.anthropic.com`, `generativelanguage.googleapis.com`, `api.groq.com`, etc.).
   - `classify_flow_direction` determines `internal` vs `outbound` vs `ingress` against VPC CIDRs.
4. **ENI-to-Workload Correlation & Behavioral Anomaly Detection:**
   - `correlate_enis` maps ENIs (`private_ip`, `subnet_id`, `security_group_ids`, `route_table_id`, `network_acl_id`) to Lambda/ECS/EC2/SageMaker workloads with `mapping_confidence` and `uncertain` flags.
   - `analyze_behaviour` detects rejected outbound connections, high-entropy DNS/domain queries (`shannon_entropy`), and destination spikes against historical baselines.

### Step 4 — Agent Correlation, Evidence Classification & Tag Hygiene
1. **Workload Correlation (`correlator.py`):** Merges control-plane candidates, config evidence, application/audit telemetry, and network observations into `DiscoveredWorkload` objects.
2. **Evidence-Driven Classification (`confidence.py`):**
   - Evaluates strong vs moderate vs weak evidence across config, application telemetry, CloudTrail audit, and network metadata.
   - Classifies each workload as `confirmed_ai_agent`, `confirmed_ai_application`, `suspected_ai_application`, `unknown_telemetry_incomplete` (missing telemetry is never treated as "clean"), or `non_ai`.
3. **Tag Hygiene:** Checks `owner`, `agent`, and `repo` governance tags and flags incomplete/untagged AI assets as tag-shadow workloads.

### Step 5 — Posture Scoring, Normalization, Integrations & Gated Controls
1. **Benchmarking & Normalization (`benchmark_engine.py`, `normalizer.py`, `aibom.py`):**
   - Evaluates OWASP Agentic, OWASP LLM, and MITRE ATLAS controls, computes posture/risk scores, and produces the 49-field `CommonAssetRecord`, 19-section `AIPassport`, and CycloneDX AIBOM.
2. **Policy & Remediation Copilot (`policy_engine.py`, `remediation_copilot.py`):** Evaluates 6 runtime behavioral signals (`context_or_loop_drift`, `new_tool_or_mcp`, `permission_creep`, `unusual_data_access`, `injection_signs`, `cost_or_latency_spike`) and generates least-privilege IAM, SCP, Guardrail, and OPA Rego (`infra/opa/ai_guardrails.rego`) remediations.
3. **CNAPP/SIEM & Gated Quarantine (`cnapp_siem.py`, `alerts.py`, `controls/aws/`):**
   - Cross-checks CNAPP inventory, verifies SIEM telemetry flow (`on`/`off`/`silent`), and routes inbound alerts through `off | dry_run | enforce` + inventory + `aispm:protected=true` + rate-limit gates to EventBridge/Lambda quarantine (`infra/aws/quarantine.yaml`).

---

## Network-Level & Agent Analysis Deep Dive

```mermaid
flowchart LR
  CP["Control Plane (Bedrock, AgentCore, SageMaker, Lambda/ECS/EKS)"] --> CAND["Workload Candidates"]
  NET["Network Controls (VPC, ENI, SG, VPCE, NAT, NFW, DNS FW, WAF, GuardDuty)"] --> OBS["NetworkObservation (Flow + DNS + NFW)"]
  LOGS["Telemetry (CloudWatch Logs, GetMetricData, CloudTrail LookupEvents)"] --> EV["Evidence Items"]
  OBS -->|join_dns_to_flows + match_provider| CORR["correlate_enis (0.95 / 0.70 / 0.35 / 0.20)"]
  CORR --> EV
  CAND --> EV
  EV -->|confidence.py| CLS["Classification (confirmed_agent / confirmed_app / suspected / unknown / non_ai)"]
  CLS --> NORM["CommonAssetRecord (49 fields) + AIPassport (19 sections) + AIBOM"]
```

### Network-Level Mechanics (`network_miner.py` & `network_controls_discovery.py`)
- **ENI-to-Workload Confidence Weights:**
  - EC2 `Attachment.InstanceId` match: **`0.95`** (certain)
  - Unique Lambda VPC ENI match: **`0.70`** (certain)
  - Shared Lambda subnet ENI: **`0.35`** (`uncertain=True`)
  - Unmapped ENI with private IP: **`0.20`** (`uncertain=True`)
- **DNS-to-Flow Join (`join_dns_to_flows`):** Links Route 53 Resolver `query_name` → `resolved_ips` to outbound `:443` VPC Flow Log / Network Firewall records, then matches domains/SNIs against `AWS_AI_PROVIDER_REGISTRY` and `get_external_ai_domains()`.
- **Behavioral Network Anomalies (`analyze_behaviour`):**
  - Blocked/rejected egress (`REJECT`, `DROP`, `BLOCK`, `DENY`)
  - Non-standard outbound ports (`unusual_outbound_port`, confidence `0.70`)
  - Long or high-entropy DNS queries (`shannon_entropy >= AWS_DNS_ENTROPY_THRESHOLD` or label length `>= AWS_DNS_LABEL_LEN_THRESHOLD`, confidence `0.60`)
  - First-seen external destinations vs historical baseline (`unexpected_external_destination`, confidence `0.70`) and high-volume outbound transfers (`>= AWS_HIGH_VOLUME_BYTES`)
- **Evidence Guardrail:** Network metadata alone is **WEAK** evidence (`<= 0.45` destination confidence) — it flags *suspected* shadow AI, never *confirmed* AI usage without application or CloudTrail corroboration.

### Agent Analysis & Governance (`aws_discovery.py`, `agentcore_discovery.py`, `policy_engine.py`)
- **Agent Metadata Captured:** Foundation model, execution `role_arn` + attached IAM policies, attached Bedrock Guardrail (`has_guardrail`, `guardrail_id`), `action_groups`, `knowledge_bases` (S3 bucket names only), AgentCore `network_mode` / `protocol` / `authorizer` / `policy_engine_arn`, and `prompts_ref` (`sha256:...` digest — raw prompt text is never retained).
- **Runtime Behavioral Signals (`policy_engine.py`):** Evaluates 6 signals against learned historical baselines (`context_or_loop_drift`, `new_tool_or_mcp`, `permission_creep`, `unusual_data_access`, `injection_signs`, `cost_or_latency_spike`).


