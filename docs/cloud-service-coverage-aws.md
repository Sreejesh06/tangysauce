# Cloud service coverage: AWS

What the connector reads from each AWS service, which fields it keeps, how it gets them, and what it does not read (and why).
Status as of 2026-12-17, branch `feat/azure-common-asset-model`.

**Status legend**

| Mark | Meaning |
| --- | --- |
| Live | Built and verified against the AWS test account (`652053590522`, read-only STS `AssumeRole` with `ExternalId`) and covered by offline unit tests (`tests/test_aws_*.py`). |
| Built | Built and covered by offline unit tests (`tests/test_aws_playbook_delta.py` and phase suites); not deployed or empty in the test account. |
| Opt-in | Built, off by default; requires an explicit env flag (and/or extra org/bucket/webhook setup). |

Everything the connector does is **read-only**. No collector creates, modifies, or deletes resources in AWS (controls and quarantine remain separate opt-in / dry-run / gated paths).

---

## 1. How the connector connects

| | AWS |
| --- | --- |
| Identity | Single-account `AWS_PROFILE` / default chain, or `sts:AssumeRole` with required `ExternalId` (`AWSSessionManager` in `connector/collectors/aws/auth.py`) |
| Required role | Read-only IAM role (`*:List*`, `*:Describe*`, `*:Get*`, plus `cloudtrail:LookupEvents`, `logs:StartQuery`, `logs:FilterLogEvents`, `cloudwatch:GetMetricData`, `ce:GetCostAndUsage*`, `iam:GetAccountAuthorizationDetails`, `iam:SimulatePrincipalPolicy`, `resource-explorer-2:Search`, `config:SelectAggregateResourceConfig`). Checked by `identity.py`; `AccessDenied` is isolated per collector and never aborts the scan. |
| Log & metric access | `logs:DescribeLogGroups`, `logs:FilterLogEvents`, `logs:StartQuery`, `logs:GetQueryResults`, `cloudwatch:GetMetricData`, `cloudtrail:DescribeTrails`, `cloudtrail:GetTrailStatus`, `cloudtrail:LookupEvents` |
| Inventory method | Direct service `List*` / `Describe*` APIs per region via `boto3`, plus cross-region `resource-explorer-2:Search`, AWS Config `SelectAggregateResourceConfig`, `resourcegroupstaggingapi:GetResources`, and Security Hub `GetResourcesV2` |
| Detail method | Per-resource `Get*` / `Describe*` calls with exponential backoff (`call_with_retry`) and pagination (`paginate_manual` / `list_op`) |
| Telemetry method | CloudWatch Logs (`filter_log_events` + `StartQuery` / `GetQueryResults` with checkpointing), CloudWatch Metrics (`GetMetricData`), CloudTrail (`LookupEvents`), VPC Flow Logs, Route 53 Resolver DNS Logs, Network Firewall Logs |
| Scope | Single account + `AWS_REGIONS` (or `AWS_AUTO_REGIONS` via `ec2:DescribeRegions` / `account:ListRegions`), or multi-account via AWS Organizations (`AWS_ORG_ENABLED=true`, `organizations:ListAccounts` + `sts:AssumeRole`) |
| Audit trail | Per-collector `permission_errors` / `collector_errors` list and CloudTrail attribution; env var **names only**, secrets **names only**, S3 **metadata/tags only**, and agent prompts **SHA-256 hashed** (`prompts_ref`) |

---

## 2. AWS: services covered

### 2.1 AI services

| Service | Status | Fields we keep | How we get it |
| --- | --- | --- | --- |
| Amazon Bedrock Foundation Models & Provisioned Throughput | Live | `model_id`, `provider`, `region`, `name`, `arn`, `model_arn`, `status`, `model_units`, custom models, imported models, inference profiles, prompt routers | `boto3("bedrock")`: `list_foundation_models`, `list_provisioned_model_throughputs`, `list_custom_models`, `list_imported_models`, `list_inference_profiles`, `list_prompt_routers` |
| Bedrock Model Customization, Evaluations & Guardrails | Live | `id`, `arn`, `name`, `status`, `region`, `enabled`, `destinations` (`cloudWatchConfig`, `s3Config`), customization jobs, evaluation jobs, model invocation jobs, marketplace model endpoints | `boto3("bedrock")`: `list_guardrails`, `get_model_invocation_logging_configuration`, `list_model_customization_jobs`, `list_evaluation_jobs`, `list_model_invocation_jobs`, `list_marketplace_model_endpoints` |
| Bedrock Knowledge Bases, Flows, Prompts & Data Sources | Live | `id`, `name`, `status`, `region`, `bucket_names` (S3 bucket names only, no objects), flow & prompt metadata | `boto3("bedrock-agent")`: `list_knowledge_bases`, `list_data_sources`, `get_data_source`, `list_flows`, `list_prompts` |
| Bedrock Agents | Live | `id`, `name`, `arn`, `region`, `status`, `foundation_model`, `role_arn`, `guardrail_id`, `has_guardrail`, `prompts_ref` (SHA-256 hash only), `action_groups`, `knowledge_bases`, `aliases`, `collaborators`, `created_at`, `updated_at` | `boto3("bedrock-agent")`: `list_agents`, `get_agent`, `list_agent_action_groups`, `list_agent_knowledge_bases`, `list_agent_aliases`, `list_agent_collaborators` |
| Bedrock AgentCore (Runtimes, Gateways, Memories, Workload Identities, Policy Engines, Browsers, Code Interpreters, Evaluators) | Live | `id`, `name`, `arn`, `region`, `status`, `role_arn`, `network_mode`, `protocol`, `authorizer`, `env_var_names` (**names only**), `prompts_ref` (SHA-256), `policy_engine_arn`, `gateway_targets`, `tags` | `boto3("bedrock-agentcore-control")`: `list_agent_runtimes`, `get_agent_runtime`, `list_agent_runtime_endpoints`, `list_gateways`, `get_gateway`, `list_gateway_targets`, `list_memories`, `get_memory`, `list_workload_identities`, `list_policy_engines`, `get_policy_engine`, `list_policies`, `list_browsers`, `list_code_interpreters`, `list_evaluators`, `list_online_evaluation_configs`, `list_tags_for_resource` |
| SageMaker Endpoints & Models | Live | `name`, `arn`, `region`, `status`, `endpoint_config`, `kms_key_id`, `encrypted`, `data_capture_enabled`, `models`, `inference_components`, `created_at`, `updated_at`, `tags` | `boto3("sagemaker")`: `list_endpoints`, `describe_endpoint`, `describe_endpoint_config`, `list_models`, `list_inference_components`, `list_tags` |
| SageMaker Notebooks, Studio Domains, Jobs, Pipelines & Governance | Live | `name`, `arn`, `region`, `status`, `role_arn`, `direct_internet_access`, `kms_key_id`, `vpc_subnet_id`, `model_package_groups`, `model_approval_status`, `monitoring_schedules`, `lineage`, `spaces`, `apps`, `feature_groups`, `hyper_parameter_tuning_jobs`, `auto_ml_jobs_v2`, `labeling_jobs`, `partner_apps`, `clusters` | `boto3("sagemaker")`: `list_notebook_instances`, `describe_notebook_instance`, `list_training_jobs`, `list_processing_jobs`, `list_transform_jobs`, `list_pipelines`, `list_domains`, `describe_domain`, `list_spaces`, `list_apps`, `list_model_package_groups`, `list_model_packages`, `list_monitoring_schedules`, `query_lineage`, `list_feature_groups`, `list_hyper_parameter_tuning_jobs`, `list_auto_ml_jobs_v2`, `list_labeling_jobs`, `list_partner_apps`, `list_clusters` |
| Managed AI Services (Comprehend, Rekognition, Textract, Transcribe, Translate, Polly, Lex V2, Kendra, Personalize, Fraud Detector) | Live | `service`, `resource_type`, `name`, `arn`, `id`, `region`, `status`, `created_at`, `usage_signal`, `tags` (job S3 input/output locations are never kept) | `comprehend:list_*`, `rekognition:describe_projects` / `list_collections`, `textract:list_adapters`, `transcribe:list_language_models` / `list_transcription_jobs`, `translate:list_terminologies` / `list_text_translation_jobs`, `polly:list_lexicons` / `list_speech_synthesis_tasks`, `lexv2-models:list_bots`, `kendra:list_indices`, `personalize:list_dataset_groups` / `list_solutions`, `frauddetector:get_detectors` |
| Amazon Q Business, Q Apps & Q in Connect | Live | `id`, `name`, `arn`, `region`, `status`, `role_arn`, `identity_type`, `kms_key`, `indices_count`, `data_sources`, `q_apps`, `qconnect_assistants`, `qconnect_ai_agents` | `boto3("qbusiness")`: `list_applications`, `get_application`, `list_indices`, `list_data_sources`; `boto3("qapps")`: `list_q_apps`; `boto3("qconnect")`: `list_assistants`, `list_ai_agents` |
| Amazon QuickSight AI Agents & Q Topics | Built | `id`, `name`, `arn`, `region`, `created_at` | `boto3("quicksight")`: `list_agents`, `list_topics` |

### 2.2 Where AI runs

| Service | Status | Fields we keep | How we get it |
| --- | --- | --- | --- |
| AWS Lambda | Live | `name`, `arn`, `region`, `runtime`, `role_arn`, `env_var_names` (**names only**), `vpc_id`, `subnet_ids`, `security_group_ids`, `function_url_auth_type`, `layers`, `tags` | `boto3("lambda")`: `list_functions`, `get_function_url_config`, `list_tags` |
| Amazon EC2 & SSM Host Inventory | Live | `instance_id`, `name`, `region`, `state`, `instance_type`, `iam_instance_profile`, `vpc_id`, `subnet_id`, `security_group_ids`, `public_ip`, `ssm_ai_packages` (AI package names only), `tags` | `boto3("ec2")`: `describe_instances`; `boto3("ssm")`: `get_inventory` (`AWS:Application` filtered to AI package prefixes) |
| Amazon ECS | Live | `cluster_arn`, `service_name`, `task_definition`, `container_images`, `env_var_names` (**names only**), `secret_names` (**names only**), `role_arn`, `subnets`, `security_groups`, `tags` | `boto3("ecs")`: `list_clusters`, `list_services`, `describe_services`, `describe_task_definition` |
| Amazon EKS | Live | `name`, `arn`, `region`, `version`, `role_arn`, `endpoint_public_access`, `vpc_config`, `nodegroups`, `fargate_profiles`, `tags` | `boto3("eks")`: `list_clusters`, `describe_cluster`, `list_nodegroups`, `list_fargate_profiles` |
| AWS App Runner & AWS Batch | Built | `service_name`, `arn`, `status`, `image_identifier`, `env_var_names` (**names only**); Batch `job_queues`, `compute_environments` | `boto3("apprunner")`: `list_services`, `describe_service`; `boto3("batch")`: `describe_job_queues`, `describe_compute_environments` |

### 2.3 Gateways, registries and events

| Service | Status | Fields we keep | How we get it |
| --- | --- | --- | --- |
| API Gateway (REST & HTTP/WebSocket) | Built | `id`, `name`, `protocol`, `endpoint`, `ai_routes_detected` (path/integration hints for Bedrock/SageMaker/OpenAI/Anthropic) | `boto3("apigateway")`: `get_rest_apis`, `get_resources`; `boto3("apigatewayv2")`: `get_apis`, `get_routes` |
| Amazon ECR & ECR Public | Live | `repository_name`, `arn`, `region`, `image_tag_mutability`, `scan_on_push`, `encryption_type`, `observed_images`, AI image/tag hints | `boto3("ecr")`: `describe_repositories`, `list_images` |
| Amazon Inspector2 & SBOM Export | Built / Opt-in | `inspector_coverage` (`resource_id`, `resource_type`, `scan_type`, `scan_status`); opt-in CycloneDX SBOM reduced to AI package names only (`sbom_ai_packages`) | `boto3("inspector2")`: `list_coverage`; opt-in `create_sbom_export`, `get_sbom_export` (`AWS_SBOM_EXPORT_ENABLED=true`, `AWS_SBOM_EXPORT_BUCKET`, `AWS_SBOM_EXPORT_KMS_KEY`) |
| EventBridge Real-Time Events | Opt-in | `source`, `detail_type`, `provisional`, `verified`, resource ARN/ID for `aws.bedrock`, `aws.bedrock-agentcore`, `aws.sagemaker` | `POST /api/aws/events` (bearer `AWS_EVENT_TOKEN`; customer creates EventBridge rule to deliver events) |

### 2.4 Data, vectors and secrets

| Service | Status | Fields we keep | How we get it |
| --- | --- | --- | --- |
| Amazon S3 (metadata only) | Live | `bucket_name`, `region`, `encryption`, `public_access_block`, `tags` (never reads objects) | `boto3("s3")`: `list_buckets`, `get_bucket_location`, `get_bucket_encryption`, `get_public_access_block`, `get_bucket_tagging` |
| S3 Vectors & OpenSearch Serverless Vector Collections | Built | `name`, `id`, `arn`, `region`, `status`, `kms_key`, `created_at` (filtered to `type == VECTORSEARCH`) | `boto3("s3vectors")`: `list_vector_buckets`; `boto3("opensearchserverless")`: `list_collections`, `batch_get_collection` |
| Secrets Manager & SSM Parameter Store (names only) | Built | `store`, `name`, `arn`, `region`, `type`, `description` (truncated), `providers` (matched AI provider names), `value_read: false` | `boto3("secretsmanager")`: `list_secrets`; `boto3("ssm")`: `describe_parameters` (`GetSecretValue` / `GetParameter` are **never** called) |

### 2.5 Network

| Service | Status | Fields we keep | How we get it |
| --- | --- | --- | --- |
| VPCs, Subnets, Route Tables, NACLs, ENIs & NAT Gateways | Live | `vpcs_count`, `enis_count`, `eni_correlations` (with `0.95` / `0.70` / `0.35` / `0.20` confidence), `nat_gateways` | `boto3("ec2")`: `describe_vpcs`, `describe_route_tables`, `describe_network_acls`, `describe_network_interfaces`, `describe_nat_gateways` |
| Security Groups & VPC Endpoints | Live | `security_groups` (`open_egress`, `open_ingress`), `vpc_endpoints` (`service_name`, `ai_service`, `policy` summarized as `allow_all` vs `restricted`) | `boto3("ec2")`: `describe_security_groups`, `describe_vpc_endpoints` |
| VPC Flow Logs | Live | Flow log config (`log_destination_type`, `traffic_type`, `status`) + parsed outbound `:443` / unusual-port flows joined to DNS queries | `boto3("ec2")`: `describe_flow_logs` + `logs:FilterLogEvents` |
| Route 53 Resolver DNS Query Logs & DNS Firewall | Live | Query log configs, firewall rule groups, parsed DNS queries matched against `AWS_AI_PROVIDER_REGISTRY` and high-entropy domain detection | `boto3("route53resolver")`: `list_resolver_query_log_configs`, `list_firewall_rule_groups`, `list_firewall_rules` + `logs:FilterLogEvents` |
| AWS Network Firewall, WAFv2 & GuardDuty | Live | Firewall logging config, parsed NFW alert/flow logs, WebACLs, GuardDuty detectors & AI-related findings | `boto3("network-firewall")`: `list_firewalls`, `describe_logging_configuration`; `boto3("wafv2")`: `list_web_acls`; `boto3("guardduty")`: `list_detectors`, `list_findings`, `get_findings` |

### 2.6 Observability, security and governance

| Service | Status | Fields we keep | How we get it |
| --- | --- | --- | --- |
| IAM Authorization & Principal Simulation | Live | `latent_ai_permissions` (roles/users/groups with inline/managed AI actions, AWS-managed AI policies, `AdministratorAccess` / `PowerUserAccess`, `wildcard`), `simulated_ai_permissions` | `boto3("iam")`: `get_account_authorization_details`, `simulate_principal_policy` |
| IAM Identity Center (SSO) | Live | `instance_arn`, `identity_store_id`, `status`, Q/Studio `sso_applications`, `sso_application_assignments` (reduced to `users` and `groups` **counts**; no user/group IDs stored) | `boto3("sso-admin")`: `list_instances`, `list_applications`, `list_application_assignments` |
| AWS Security Hub (V2 AI/ML) | Built | `securityhub_ai_resources` (`ResourceCategory == "AI/ML"`), `securityhub_ai_findings` (Bedrock, SageMaker, AgentCore) | `boto3("securityhub")`: `get_resources_v2`, `get_findings_v2` |
| AWS Resource Explorer, AWS Config Aggregator & Tagging API | Built | `resource_explorer` (AI service ARNs), `config_aggregate` (`AI_CONFIG_TYPES` SQL query), `tagged_ai_resources` + `owner`/`agent`/`repo` tag hygiene | `boto3("resource-explorer-2")`: `search`; `boto3("config")`: `describe_configuration_aggregators`, `select_aggregate_resource_config`; `boto3("resourcegroupstaggingapi")`: `get_resources` |
| AWS Organizations Multi-Account & Region Discovery | Opt-in | `account_id`, `name`, `status`, merged multi-account inventory and weakest-link coverage | `boto3("organizations")`: `list_accounts` (`AWS_ORG_ENABLED=true` + `AWS_ORG_ROLE_NAME` + `ExternalId`); `ec2:describe_regions` / `account:list_regions` |
| Local IaC Cross-Check (`iac_scanner.py`) | Built | Terraform / CloudFormation / CDK AI resource declarations cross-checked against live assets to surface unmanaged/shadow AI | Local filesystem scan (`AWS_IAC_PATHS`) |

### 2.7 Telemetry from CloudWatch Logs, Metrics & CloudTrail

| Source | Status | What we read |
| --- | --- | --- |
| CloudWatch Logs (`filter_log_events` & `StartQuery`) | Live | Log group inventory (`describe_log_groups`), `bedrock_invocation` and `agent_tool_execution_log` signals, GenAI OTel markers, and stdout AI SDK/host markers with checkpointing (`AWS_CHECKPOINT_FILE`) |
| CloudWatch Metrics (`GetMetricData`) | Live | `AWS/BedrockAgentCore`, `AWS/SageMaker`, and Managed AI invocation counts, latencies, and error series (`metrics_miner.py`) |
| CloudTrail (`LookupEvents`) | Live | `InvokeModel`, `InvokeAgent`, `InvokeEndpoint`, and AI control-plane/network mutations (`DescribeTrails`, `GetTrailStatus`, `LookupEvents`) |

### 2.8 Billing, Marketplace & third-party integrations

| Service | Status | Fields we keep | How we get it |
| --- | --- | --- | --- |
| AWS Cost Explorer & BCM Data Exports | Built | `cost_services` (30-day AI services), `cost_resources` (14-day per-resource `UnblendedCost`, flagging untagged/stateless), `cost_exports` | `boto3("ce")`: `get_dimension_values`, `get_cost_and_usage_with_resources`; `boto3("bcm-data-exports")`: `list_exports` (controlled by `AWS_COST_EXPLORER_ENABLED`, default `true`) |
| AWS Marketplace Agreements | Live | `agreement_id`, `status`, `product_id`, `start`, `end`, plus Marketplace-sourced SageMaker model packages | `boto3("marketplace-agreement")`: `search_agreements` (`us-east-1`) |
| CNAPP / SIEM / Alert Integrations | Opt-in | `cnapp_crosscheck` (inventory gap check), `telemetry_assurance` (`on` / `off` / `silent` / `unknown`), gated quarantine routing (`off` / `dry_run` / `enforce`) | `AWS_CNAPP_*` / `AWS_SIEM_*` adapters; `POST /api/integrations/alerts` (`AWS_ALERT_TOKEN`) |

---

## 3. What is not done, and why

### 3.1 Needs write access: skipped on purpose

The connector is **read-only** by design.

| What | Why not |
| --- | --- |
| Creating SCPs (`organizations:CreatePolicy`), AgentCore Policy Engines, Bedrock Guardrails, or VPC/DNS Firewall rules | Needs write access. The connector generates remediation plans, Terraform/OPA rules, and recommendations only. |
| Turning on Bedrock invocation logging, SageMaker endpoint data capture, VPC Flow Logs, or CloudTrail trails | Needs write access. The connector reports where logging is off or silent. |
| Creating EventBridge rules (`aws.bedrock-agentcore`, `aws.sagemaker`) that push to `/api/aws/events` | Needs write access in the customer account. A customer admin deploys the rule once; the connector only receives events. |
| Quarantine execution (`StopTrainingJob`, `DeleteEndpoint`, Lambda SG-swap, role detachment) | Needs write access; isolated behind explicit `off` / `dry_run` / `enforce` gates and separate from the read-only discovery role. |

### 3.2 Needs opt-in or extra setup: built but off by default

| What | Extra requirement | Flag |
| --- | --- | --- |
| Multi-account AWS Organizations scan | Management/delegated-admin `organizations:ListAccounts` + `sts:AssumeRole` with `ExternalId` into member accounts | `AWS_ORG_ENABLED=true`, `AWS_ORG_ROLE_NAME` |
| Inspector2 CycloneDX SBOM export | S3 destination bucket + KMS key ARN (`s3Destination.kmsKeyArn`) | `AWS_SBOM_EXPORT_ENABLED=true`, `AWS_SBOM_EXPORT_BUCKET`, `AWS_SBOM_EXPORT_KMS_KEY` |
| Real-time EventBridge & CNAPP/SIEM alert ingestion | Inbound bearer token + customer-configured EventBridge/SOAR push | `AWS_EVENT_TOKEN`, `AWS_ALERT_TOKEN` |
| Local IaC shadow cross-check | Local repo/IaC directory paths mounted or configured | `AWS_IAC_PATHS` |

### 3.3 Would expose secrets or content: skipped on purpose

| What | Why not |
| --- | --- |
| Lambda / ECS / AgentCore / App Runner environment variable **values** | Returns API keys and secrets. We keep env var **names only**. |
| Secrets Manager secret values & SSM Parameter values (`GetSecretValue`, `GetParameter`) | Returns secrets. We call `list_secrets` / `describe_parameters` for **names and descriptions only** (`value_read: false`). |
| S3 bucket object contents (including Bedrock Knowledge Base data sources & SageMaker job inputs/outputs) | Customer data. We read bucket encryption/public-access/tag metadata and bucket names only; job S3 locations are discarded. |
| Bedrock / AgentCore agent system prompt & instruction text | Sensitive IP/content. We store a **SHA-256 hash (`prompts_ref`) only**. |
| Prompt and completion payloads in logs / traces | Sensitive content. We read invocation signals, token counts, and metadata only. |
| Identity Center user/group identifiers | PII. Assignments are reduced to `users` and `groups` integer counts only. |
