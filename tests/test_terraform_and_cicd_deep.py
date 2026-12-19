from __future__ import annotations

import json
import re

from collectors.cicd_scanner import scan_pipelines
from collectors.iac_core import match_declarations, parse_iac_files

PLANTED_SECRETS = [
    "PLANTED_TF_SECRET_VAR_101",
    "PLANTED_TF_TOKEN_VAR_202",
    "PLANTED_TF_PASSWORD_VAR_303",
    "PLANTED_TF_KEY_VAR_404",
    "PLANTED_TF_CREDENTIAL_VAR_505",
    "PLANTED_TF_SENSITIVE_FLAG_606",
    "PLANTED_TF_LOCAL_SECRET_707",
    "PLANTED_TF_TAG_API_KEY_808",
    "PLANTED_CI_GHA_SECRET_909",
    "PLANTED_CI_GITLAB_SECRET_1010",
    "PLANTED_CI_RULE_VAR_SECRET_1111",
    "PLANTED_CI_PROMPT_TEXT_1212",
]


def test_iac_kinds_filter_isolates_terraform_and_preserves_default() -> None:
    files = [
        {
            "path": "infra/main.tf",
            "text": 'resource "aws_bedrockagent_agent" "a" {\n  agent_name = "tf-agent"\n}\n',
        },
        {
            "path": "infra/plan.json",
            "text": json.dumps(
                {
                    "format_version": "1.2",
                    "values": {
                        "root_module": {
                            "resources": [
                                {
                                    "address": "aws_sagemaker_endpoint.ep",
                                    "type": "aws_sagemaker_endpoint",
                                    "name": "ep",
                                    "values": {"name": "tf-state-ep"},
                                }
                            ]
                        }
                    },
                }
            ),
        },
        {
            "path": "infra/ai.bicep",
            "text": "resource aoai 'Microsoft.CognitiveServices/accounts@2024-10-01' = {\n  name: 'bicep-aoai'\n}\n",
        },
        {
            "path": "infra/cfn.yaml",
            "text": (
                "AWSTemplateFormatVersion: '2010-09-09'\n"
                "Resources:\n"
                "  Guard:\n"
                "    Type: AWS::Bedrock::Guardrail\n"
                "    Properties:\n"
                "      Name: cfn-guardrail\n"
            ),
        },
    ]

    all_decls = parse_iac_files(files)
    assert len(all_decls) == 4

    tf_only = parse_iac_files(files, iac_kinds=("terraform",))
    assert len(tf_only) == 2
    assert {d["iac_format"] for d in tf_only} == {"terraform", "terraform_plan"}
    assert {d["name"] for d in tf_only} == {"tf-agent", "tf-state-ep"}

    bicep_only = parse_iac_files(files, iac_kinds=("bicep",))
    assert len(bicep_only) == 1
    assert bicep_only[0]["iac_format"] == "bicep"

    assert parse_iac_files(files, iac_kinds=()) == []


def test_terraform_multifile_locals_non_secret_vars_and_sensitive_suppression() -> None:
    files = [
        {
            "path": "infra/aws/variables.tf",
            "text": (
                'variable "env" {\n  type    = string\n  default = "prod"\n}\n'
                'variable "org" {\n  default = "acme"\n}\n'
                f'variable "api_key" {{\n  default = "{PLANTED_SECRETS[0]}"\n}}\n'
                f'variable "hf_token" {{\n  default = "{PLANTED_SECRETS[1]}"\n}}\n'
                f'variable "admin_password" {{\n  default = "{PLANTED_SECRETS[2]}"\n}}\n'
                f'variable "signing_key" {{\n  default = "{PLANTED_SECRETS[3]}"\n}}\n'
                f'variable "aws_credential" {{\n  default = "{PLANTED_SECRETS[4]}"\n}}\n'
                'variable "opaque_id" {\n'
                f'  default   = "{PLANTED_SECRETS[5]}"\n'
                "  sensitive = true\n"
                "}\n"
            ),
        },
        {
            "path": "infra/aws/locals.tf",
            "text": (
                "locals {\n"
                '  prefix     = "${var.org}-${var.env}"\n'
                '  agent_name = "${local.prefix}-support-agent"\n'
                '  fmt_name   = format("%s-%s-guardrail", var.org, var.env)\n'
                '  partial    = "${local.prefix}-${var.missing_suffix}"\n'
                f'  secret_tok = "{PLANTED_SECRETS[6]}"\n'
                "}\n"
            ),
        },
        {
            "path": "infra/aws/main.tf",
            "text": (
                'resource "aws_bedrockagent_agent" "support" {\n'
                "  agent_name = local.agent_name\n"
                "}\n"
                'resource "aws_bedrock_guardrail" "guard" {\n'
                "  name = local.fmt_name\n"
                "}\n"
                'resource "aws_sagemaker_endpoint" "partial_ep" {\n'
                '  name = "${local.partial}-ep"\n'
                "}\n"
                'resource "aws_bedrockagentcore_gateway" "blocked_sec" {\n'
                '  name = "gw-${var.api_key}-${var.opaque_id}"\n'
                "}\n"
                'resource "aws_bedrockagentcore_memory" "blocked_direct" {\n'
                "  name = var.hf_token\n"
                "}\n"
                'resource "aws_kendra_index" "blocked_local" {\n'
                "  name = local.secret_tok\n"
                "}\n"
            ),
        },
        # Separate directory must NOT inherit infra/aws variables/locals.
        {
            "path": "infra/other/main.tf",
            "text": (
                'resource "aws_bedrockagent_agent" "isolated" {\n'
                '  agent_name = "other-${var.env}-agent"\n'
                "}\n"
            ),
        },
    ]

    decls = parse_iac_files(files, iac_kinds=("terraform",))
    by_addr = {d["address"]: d for d in decls}

    assert by_addr["aws_bedrockagent_agent.support"]["resolved"] is True
    assert by_addr["aws_bedrockagent_agent.support"]["name"] == "acme-prod-support-agent"

    assert by_addr["aws_bedrock_guardrail.guard"]["resolved"] is True
    assert by_addr["aws_bedrock_guardrail.guard"]["name"] == "acme-prod-guardrail"

    partial = by_addr["aws_sagemaker_endpoint.partial_ep"]
    assert partial["resolved"] is False
    assert partial["name"] == ""
    assert partial["name_pattern"] != ""
    assert re.fullmatch(partial["name_pattern"], "acme-prod-blue-ep")
    assert not re.fullmatch(partial["name_pattern"], "other-dev-blue-ep")

    blocked_sec = by_addr["aws_bedrockagentcore_gateway.blocked_sec"]
    assert blocked_sec["resolved"] is False
    assert blocked_sec["name"] == ""
    assert re.fullmatch(blocked_sec["name_pattern"], "gw-x-y")

    assert by_addr["aws_bedrockagentcore_memory.blocked_direct"]["resolved"] is False
    assert by_addr["aws_bedrockagentcore_memory.blocked_direct"]["name"] == ""
    assert by_addr["aws_bedrockagentcore_memory.blocked_direct"]["name_pattern"] == ""

    assert by_addr["aws_kendra_index.blocked_local"]["resolved"] is False
    assert by_addr["aws_kendra_index.blocked_local"]["name"] == ""
    assert by_addr["aws_kendra_index.blocked_local"]["name_pattern"] == ""

    # Directory isolation check: infra/other must not resolve var.env from infra/aws
    isolated = by_addr["aws_bedrockagent_agent.isolated"]
    assert isolated["resolved"] is False
    assert isolated["name"] == ""
    assert re.fullmatch(isolated["name_pattern"], "other-staging-agent")

    serialized = json.dumps(decls)
    for sec in PLANTED_SECRETS[:7]:
        assert sec not in serialized


def test_terraform_tags_labels_and_dynamic_collection_across_clouds() -> None:
    files = [
        {
            "path": "infra/vars.tf",
            "text": (
                'variable "env" {\n  default = "prod"\n}\n'
                'variable "owner_email" {\n  default = "ml-lead@acme.com"\n}\n'
            ),
        },
        {
            "path": "infra/locals.tf",
            "text": (
                "locals {\n"
                "  common_tags = {\n"
                '    Environment = var.env\n'
                '    Cost_Center = "CC-4200"\n'
                '    secret_note = "DROP_ME"\n'
                "  }\n"
                "}\n"
            ),
        },
        {
            "path": "infra/multi.tf",
            "text": (
                'resource "aws_bedrockagent_agent" "agents" {\n'
                '  for_each   = toset(["support", "sales"])\n'
                '  agent_name = "agent-${each.key}"\n'
                "  tags = merge(local.common_tags, {\n"
                "    Owner   = var.owner_email\n"
                '    Team    = "bedrock-ops"\n'
                '    Service = "customer-ai"\n'
                f'    api_key = "{PLANTED_SECRETS[7]}"\n'
                '    nested  = { ignore = "yes" }\n'
                "  })\n"
                "}\n"
                'resource "azurerm_ai_foundry" "hub" {\n'
                "  count = 2\n"
                '  name  = "foundry-${count.index}"\n'
                "  tags = {\n"
                '    OWNER   = "azure-ai@acme.com"\n'
                '    team    = "foundry-core"\n'
                '    env     = "staging"\n'
                "    enabled = true\n"
                "  }\n"
                "}\n"
                'resource "google_vertex_ai_endpoint" "chat" {\n'
                '  display_name = "vertex-chat"\n'
                "  labels = {\n"
                '    owner       = "gcp-ml@acme.com"\n'
                '    team        = "vertex-platform"\n'
                '    cost-center = "cc-900"\n'
                '    service     = "chat-api"\n'
                "  }\n"
                "}\n"
            ),
        },
    ]

    decls = parse_iac_files(files, iac_kinds=("terraform",))
    by_addr = {d["address"]: d for d in decls}

    for key in ("support", "sales"):
        aws_d = by_addr[f'aws_bedrockagent_agent.agents["{key}"]']
        assert aws_d["name"] == f"agent-{key}"
        assert aws_d["resolved"] is True
        assert aws_d["is_dynamic_collection"] is True
        assert aws_d["owner_hint"] == "ml-lead@acme.com"
        assert aws_d["team_hint"] == "bedrock-ops"
        assert aws_d["tags"] == {
            "environment": "prod",
            "cost_center": "CC-4200",
            "owner": "ml-lead@acme.com",
            "team": "bedrock-ops",
            "service": "customer-ai",
        }

    az_d = by_addr["azurerm_ai_foundry.hub"]
    assert az_d["is_dynamic_collection"] is True
    assert az_d["owner_hint"] == "azure-ai@acme.com"
    assert az_d["team_hint"] == "foundry-core"
    assert az_d["tags"] == {
        "owner": "azure-ai@acme.com",
        "team": "foundry-core",
        "env": "staging",
    }

    gcp_d = by_addr["google_vertex_ai_endpoint.chat"]
    assert gcp_d.get("is_dynamic_collection") is not True
    assert gcp_d["owner_hint"] == "gcp-ml@acme.com"
    assert gcp_d["team_hint"] == "vertex-platform"
    assert gcp_d["tags"] == {
        "owner": "gcp-ml@acme.com",
        "team": "vertex-platform",
        "cost_center": "cc-900",
        "service": "chat-api",
    }

    serialized = json.dumps(decls)
    assert PLANTED_SECRETS[7] not in serialized
    assert "DROP_ME" not in serialized


def test_terraform_nested_local_modules_depth_traversal_and_cycle_safety() -> None:
    files = [
        {
            "path": "infra/main.tf",
            "text": (
                'module "prod_stack" {\n'
                '  source = "./modules/level1"\n'
                '  env    = "prod"\n'
                "}\n"
                'module "dev_stack" {\n'
                '  source = "./modules/level1"\n'
                '  env    = "dev"\n'
                "}\n"
                'module "escape" {\n'
                '  source = "../../../../etc/passwd"\n'
                "}\n"
                'module "cycle" {\n'
                '  source = "./modules/cycle_a"\n'
                "}\n"
            ),
        },
        {
            "path": "infra/modules/level1/variables.tf",
            "text": 'variable "env" {\n  default = "sandbox"\n}\n',
        },
        {
            "path": "infra/modules/level1/main.tf",
            "text": (
                'resource "aws_bedrockagent_agent" "l1_agent" {\n'
                '  agent_name = "l1-${var.env}-agent"\n'
                "}\n"
                'module "sub" {\n'
                '  source = "../level2"\n'
                "  env    = var.env\n"
                "}\n"
            ),
        },
        {
            "path": "infra/modules/level2/variables.tf",
            "text": 'variable "env" {\n  default = "sandbox"\n}\n',
        },
        {
            "path": "infra/modules/level2/main.tf",
            "text": (
                'module "deep" {\n'
                '  source = "./level3"\n'
                "  env    = var.env\n"
                "}\n"
            ),
        },
        {
            "path": "infra/modules/level2/level3/variables.tf",
            "text": 'variable "env" {\n  default = "sandbox"\n}\n',
        },
        {
            "path": "infra/modules/level2/level3/main.tf",
            "text": (
                'resource "google_vertex_ai_reasoning_engine" "l3_engine" {\n'
                '  display_name = "engine-${var.env}"\n'
                "}\n"
                'module "too_deep" {\n'
                '  source = "./level4"\n'
                "}\n"
            ),
        },
        {
            "path": "infra/modules/level2/level3/level4/main.tf",
            "text": (
                'resource "azurerm_search_service" "l4_ignored" {\n'
                '  name = "should-not-recurse-depth-4"\n'
                "}\n"
            ),
        },
        {
            "path": "infra/modules/cycle_a/main.tf",
            "text": (
                'resource "aws_bedrock_guardrail" "ca" {\n'
                '  name = "cycle-guard"\n'
                "}\n"
                'module "b" {\n'
                '  source = "../cycle_b"\n'
                "}\n"
            ),
        },
        {
            "path": "infra/modules/cycle_b/main.tf",
            "text": (
                'module "a" {\n'
                '  source = "../cycle_a"\n'
                "}\n"
            ),
        },
    ]

    decls = parse_iac_files(files, iac_kinds=("terraform",))
    by_addr = {d["address"]: d for d in decls}

    assert "module.prod_stack.aws_bedrockagent_agent.l1_agent" in by_addr
    assert by_addr["module.prod_stack.aws_bedrockagent_agent.l1_agent"]["name"] == "l1-prod-agent"
    assert by_addr["module.prod_stack.aws_bedrockagent_agent.l1_agent"]["file_path"] == "infra/modules/level1/main.tf"

    assert "module.dev_stack.aws_bedrockagent_agent.l1_agent" in by_addr
    assert by_addr["module.dev_stack.aws_bedrockagent_agent.l1_agent"]["name"] == "l1-dev-agent"

    # Depth 3 qualified address resolved from depth 0 -> 1 -> 2 -> 3
    l3_prod_addr = "module.prod_stack.module.sub.module.deep.google_vertex_ai_reasoning_engine.l3_engine"
    l3_dev_addr = "module.dev_stack.module.sub.module.deep.google_vertex_ai_reasoning_engine.l3_engine"
    assert by_addr[l3_prod_addr]["name"] == "engine-prod"
    assert by_addr[l3_dev_addr]["name"] == "engine-dev"

    # Depth 4 must not be recursed into and child modules must not emit duplicate root entries
    assert all("l4_ignored" not in addr for addr in by_addr)
    assert "aws_bedrockagent_agent.l1_agent" not in by_addr
    assert "google_vertex_ai_reasoning_engine.l3_engine" not in by_addr

    # Cycle emits safely once without infinite recursion
    assert by_addr["module.cycle.aws_bedrock_guardrail.ca"]["name"] == "cycle-guard"


def test_terraform_tf_json_locals_vars_tags_and_for_each() -> None:
    tf_json = json.dumps(
        {
            "variable": {
                "env": {"default": "prod"},
                "api_key": {"default": "SHOULD_NEVER_LEAK_TFJSON"},
            },
            "locals": {
                "ep_name": "vertex-${var.env}-ep",
            },
            "resource": {
                "google_vertex_ai_endpoint": {
                    "ep": {
                        "for_each": ["a", "b"],
                        "display_name": "${local.ep_name}",
                        "labels": {
                            "Owner": "tfjson-owner@acme.com",
                            "Team": "tfjson-ml",
                            "api_key": "SHOULD_NEVER_LEAK_LABEL",
                        },
                    }
                }
            },
        }
    )
    decls = parse_iac_files([{"path": "infra/main.tf.json", "text": tf_json}], iac_kinds=("terraform",))
    assert len(decls) == 1
    d = decls[0]
    assert d["name"] == "vertex-prod-ep"
    assert d["resolved"] is True
    assert d["is_dynamic_collection"] is True
    assert d["owner_hint"] == "tfjson-owner@acme.com"
    assert d["team_hint"] == "tfjson-ml"
    assert "SHOULD_NEVER_LEAK" not in json.dumps(decls)


def test_terraform_full_multicloud_resource_coverage_and_show_json() -> None:
    aws_tf = """
resource "aws_bedrockagent_agent" "r1" { agent_name = "a1" }
resource "aws_bedrockagent_knowledge_base" "r2" { name = "kb1" }
resource "aws_bedrock_guardrail" "r3" { name = "gr1" }
resource "aws_bedrock_custom_model" "r4" { custom_model_name = "cm1" }
resource "aws_bedrock_provisioned_model_throughput" "r5" { provisioned_model_name = "pmt1" }
resource "aws_bedrock_inference_profile" "r6" { name = "ip1" }
resource "aws_bedrockagent_flow" "r7" { name = "fl1" }
resource "aws_bedrockagent_prompt" "r8" { name = "pr1" }
resource "aws_bedrockagentcore_agent_runtime" "r9" { agent_runtime_name = "rt1" }
resource "aws_bedrockagentcore_gateway" "r10" { gateway_name = "gw1" }
resource "aws_bedrockagentcore_memory" "r11" { memory_name = "mem1" }
resource "aws_bedrockagentcore_policy_engine" "r12" { name = "pe1" }
resource "aws_sagemaker_endpoint" "r13" { endpoint_name = "sm-ep" }
resource "aws_sagemaker_model" "r14" { model_name = "sm-mdl" }
resource "aws_sagemaker_notebook_instance" "r15" { notebook_instance_name = "sm-nb" }
resource "aws_sagemaker_domain" "r16" { domain_name = "sm-dom" }
resource "aws_sagemaker_pipeline" "r17" { pipeline_name = "sm-pipe" }
resource "aws_sagemaker_model_package_group" "r18" { model_package_group_name = "sm-mpg" }
resource "aws_kendra_index" "r19" { name = "kendra1" }
resource "aws_lexv2models_bot" "r20" { name = "lex2" }
resource "aws_lex_bot" "r21" { name = "lex1" }
resource "aws_qbusiness_application" "r22" { display_name = "qb1" }
"""
    azure_tf = """
resource "azurerm_cognitive_account" "a1" { name = "cog1" }
resource "azurerm_ai_services" "a2" { name = "ais1" }
resource "azurerm_cognitive_deployment" "a3" { name = "dep1" }
resource "azurerm_cognitive_account_project" "a4" { name = "cproj1" }
resource "azurerm_ai_foundry" "a5" { name = "fhub1" }
resource "azurerm_ai_foundry_project" "a6" { name = "fproj1" }
resource "azurerm_machine_learning_workspace" "a7" { name = "mlw1" }
resource "azurerm_search_service" "a8" { name = "srch1" }
resource "azurerm_bot_service_azure_bot" "a9" { name = "bot1" }
resource "azurerm_bot_channels_registration" "a10" { name = "bot2" }
"""
    gcp_tf = """
resource "google_vertex_ai_endpoint" "g1" { display_name = "vep1" }
resource "google_vertex_ai_reasoning_engine" "g2" { display_name = "vre1" }
resource "google_vertex_ai_index" "g3" { display_name = "vidx1" }
resource "google_vertex_ai_index_endpoint" "g4" { display_name = "viep1" }
resource "google_vertex_ai_dataset" "g5" { display_name = "vds1" }
resource "google_vertex_ai_featurestore" "g6" { name = "vfs1" }
resource "google_vertex_ai_feature_online_store" "g7" { name = "vfos1" }
resource "google_discovery_engine_search_engine" "g8" { display_name = "des1" }
resource "google_discovery_engine_chat_engine" "g9" { display_name = "dec1" }
resource "google_discovery_engine_data_store" "g10" { data_store_id = "deds1" }
resource "google_model_armor_template" "g11" { template_id = "ma1" }
"""
    show_state = {
        "format_version": "1.0",
        "terraform_version": "1.9.5",
        "values": {
            "root_module": {
                "resources": [
                    {
                        "address": "aws_bedrockagent_agent.from_state[0]",
                        "type": "aws_bedrockagent_agent",
                        "name": "from_state",
                        "index": 0,
                        "values": {
                            "agent_name": "state-agent-0",
                            "tags": {"Owner": "state-owner@acme.com", "Team": "state-ai"},
                        },
                    }
                ],
                "child_modules": [
                    {
                        "address": "module.gcp_ai",
                        "resources": [
                            {
                                "address": "module.gcp_ai.google_vertex_ai_featurestore.fs",
                                "type": "google_vertex_ai_featurestore",
                                "name": "fs",
                                "values": {
                                    "name": "state-fs",
                                    "labels": {"owner": "gcp-owner@acme.com"},
                                },
                            }
                        ],
                    }
                ],
            }
        },
    }

    decls = parse_iac_files(
        [
            {"path": "aws/main.tf", "text": aws_tf},
            {"path": "azure/main.tf", "text": azure_tf},
            {"path": "gcp/main.tf", "text": gcp_tf},
            {"path": "state/show.json", "text": json.dumps(show_state)},
        ],
        iac_kinds=("terraform",),
    )

    assert len([d for d in decls if d["file_path"] == "aws/main.tf"]) == 22
    assert len([d for d in decls if d["file_path"] == "azure/main.tf"]) == 10
    assert len([d for d in decls if d["file_path"] == "gcp/main.tf"]) == 11

    by_addr = {d["address"]: d for d in decls}
    st_aws = by_addr["aws_bedrockagent_agent.from_state[0]"]
    assert st_aws["iac_format"] == "terraform_plan"
    assert st_aws["is_dynamic_collection"] is True
    assert st_aws["owner_hint"] == "state-owner@acme.com"
    assert st_aws["team_hint"] == "state-ai"

    st_gcp = by_addr["module.gcp_ai.google_vertex_ai_featurestore.fs"]
    assert st_gcp["owner_hint"] == "gcp-owner@acme.com"

    # End-to-end type-safe match_declarations check
    hits = match_declarations(decls, cloud="aws", resource_type="AWS::Lex::Bot", name="lex1")
    assert len(hits) == 1
    assert hits[0]["address"] == "aws_lex_bot.r21"


def test_github_actions_matrix_anchors_reusable_workflows_and_opa_tf_correlation() -> None:
    files = [
        {
            "path": ".github/workflows/deploy-ai-tf.yml",
            "text": (
                "name: Deploy AI Terraform\n"
                "on:\n"
                "  push:\n"
                "    branches: [main]\n"
                "  pull_request:\n"
                "    branches: [main]\n"
                "x-common-env: &common_env\n"
                "  TF_IN_AUTOMATION: 'true'\n"
                "  OPENAI_API_KEY: ${{ secrets.OPENAI_API_KEY }}\n"
                "jobs:\n"
                "  opa-gate:\n"
                "    uses: ./.github/reusable/opa-tf-gate.yml\n"
                "    secrets: inherit\n"
                "  eval-matrix:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        runner: [ubuntu-latest, self-hosted-gpu]\n"
                "    runs-on: ${{ matrix.runner }}\n"
                "    env:\n"
                "      <<: *common_env\n"
                "    steps:\n"
                "      - uses: actions/checkout@v4\n"
                "      - run: pip install openai\n"
                "  apply-tf:\n"
                "    needs: [opa-gate, eval-matrix]\n"
                "    runs-on: ubuntu-latest\n"
                "    permissions:\n"
                "      id-token: write\n"
                "      contents: read\n"
                "    steps:\n"
                "      - uses: aws-actions/configure-aws-credentials@v4\n"
                "        with:\n"
                "          role-to-assume: arn:aws:iam::123456789012:role/tf-deploy\n"
                "          aws-region: us-east-1\n"
                "      - run: |\n"
                "          terraform plan -out=tfplan\n"
                "          terraform show -json tfplan > tfplan.json\n"
                "          terraform apply -auto-approve tfplan\n"
                f"          echo '{PLANTED_SECRETS[11]}'\n"
            ),
        },
        {
            "path": ".github/reusable/opa-tf-gate.yml",
            "text": (
                "name: Reusable OPA Gate\n"
                "on: workflow_call\n"
                "jobs:\n"
                "  policy:\n"
                "    runs-on: ubuntu-latest\n"
                "    steps:\n"
                "      - run: |\n"
                "          terraform show -json tfplan > tfplan.json\n"
                "          opa eval -d infra/opa -i tfplan.json --fail-defined 'data.aispm.deny'\n"
            ),
        },
        {
            "path": ".github/workflows/soft-bypass.yml",
            "text": (
                "name: Soft Gate Check\n"
                "on: [push]\n"
                "env:\n"
                f"  ANTHROPIC_API_KEY: {PLANTED_SECRETS[8]}\n"
                "jobs:\n"
                "  check:\n"
                "    runs-on: ubuntu-latest\n"
                "    steps:\n"
                "      - run: checkov -d infra/ --soft-fail\n"
            ),
        },
    ]

    result = scan_pipelines(files, repo_url="https://github.com/acme/ai-infra", ai_context=True)
    assert result["parse_errors"] == []

    by_path = {p["path"]: p for p in result["pipelines"]}
    assert ".github/workflows/deploy-ai-tf.yml" in by_path
    assert ".github/reusable/opa-tf-gate.yml" in by_path

    deploy_p = by_path[".github/workflows/deploy-ai-tf.yml"]
    assert deploy_p["identity"] == "oidc"
    assert "gpu_runner" in deploy_p["ai_signals"]
    assert "OPENAI_API_KEY" in deploy_p["secret_names"]
    assert "CICD1" in deploy_p["rules"]
    assert "CICD2" in deploy_p["rules"]
    assert "CICD4" in deploy_p["rules"]
    # Enforcing OPA gate inside ./.github/reusable/opa-tf-gate.yml must satisfy CICD5!
    assert "CICD5-MISSING-IAC-OPA-GATE" not in {f["rule_id"] for f in result["findings"]}

    serialized = json.dumps(result)
    assert PLANTED_SECRETS[8] not in serialized
    assert PLANTED_SECRETS[11] not in serialized
    assert "terraform show -json tfplan" not in serialized

    # Verify same-org reusable AI workflow on pull_request_target triggers CICD1 + CICD7
    # and a --soft-fail / || true gate fails CICD5 when no enforcing gate is present.
    bypass_res = scan_pipelines(
        [
            {
                "path": ".github/workflows/pr-ai-reusable.yml",
                "text": (
                    "name: PR AI Reusable\n"
                    "on: [pull_request_target]\n"
                    "permissions:\n"
                    "  contents: read\n"
                    "jobs:\n"
                    "  review:\n"
                    "    uses: acme/platform/.github/workflows/ai-review.yml@v1\n"
                    "    secrets: inherit\n"
                ),
            },
            {
                "path": ".github/workflows/soft-only-tf.yaml",
                "text": (
                    "name: Soft Only TF\n"
                    "on: [push]\n"
                    "jobs:\n"
                    "  deploy:\n"
                    "    runs-on: ubuntu-latest\n"
                    "    steps:\n"
                    "      - run: opa eval -d infra/opa -i tfplan.json data.deny || true\n"
                    "      - run: terraform apply -auto-approve\n"
                ),
            },
        ],
        repo_url="https://github.com/acme/ai-infra",
        ai_context=True,
    )
    bypass_ids = {f["rule_id"] for f in bypass_res["findings"]}
    assert "CICD1-PIPELINE-AI-CALL" in bypass_ids
    assert "CICD7-UNTRUSTED-AI-ACTION-TRIGGER" in bypass_ids
    assert "CICD5-MISSING-IAC-OPA-GATE" in bypass_ids


def test_gitlab_ci_extends_anchors_rules_vars_child_pipeline_and_opa_correlation() -> None:
    files = [
        {
            "path": ".gitlab-ci.yaml",
            "text": (
                "stages: [validate, check, deploy]\n"
                "include:\n"
                "  - local: ci/templates.yml\n"
                ".oidc_aws:\n"
                "  id_tokens:\n"
                "    AWS_ID_TOKEN:\n"
                "      aud: https://sts.amazonaws.com\n"
                ".opa_base:\n"
                "  stage: check\n"
                "  allow_failure: true\n"
                "  script:\n"
                "    - terraform show -json tfplan > tfplan.json\n"
                "    - conftest test tfplan.json -p infra/opa/\n"
                "opa_enforcing:\n"
                "  extends: .opa_base\n"
                "  allow_failure: false\n"
                "deploy_tf:\n"
                "  stage: deploy\n"
                "  extends:\n"
                "    - .oidc_aws\n"
                "  rules:\n"
                "    - if: '$CI_COMMIT_BRANCH == \"main\"'\n"
                "      variables:\n"
                f"        OPENAI_API_KEY: \"{PLANTED_SECRETS[10]}\"\n"
                "  script:\n"
                "    - !reference [.shared_ai, script]\n"
                "    - terraform apply -auto-approve\n"
                "child_tf:\n"
                "  stage: deploy\n"
                "  trigger:\n"
                "    include:\n"
                "      - local: ci/child-tf.yml\n"
            ),
        },
        {
            "path": "ci/templates.yml",
            "text": (
                ".shared_ai:\n"
                "  variables:\n"
                f"    HF_TOKEN: \"{PLANTED_SECRETS[9]}\"\n"
                "  script:\n"
                "    - pip install anthropic\n"
                "    - trivy config infra/\n"
            ),
        },
        {
            "path": "ci/child-tf.yml",
            "text": (
                "child_apply:\n"
                "  tags: [gpu-runner]\n"
                "  script:\n"
                "    - tofu apply -auto-approve\n"
            ),
        },
    ]

    result = scan_pipelines(files, repo_url="https://gitlab.com/acme/ai-infra", ai_context=True)
    assert result["parse_errors"] == []

    by_path = {p["path"]: p for p in result["pipelines"]}
    assert set(by_path) == {".gitlab-ci.yaml", "ci/templates.yml", "ci/child-tf.yml"}

    root_p = by_path[".gitlab-ci.yaml"]
    assert root_p["identity"] == "oidc"
    assert "CICD1" in root_p["rules"]
    assert "CICD2" in root_p["rules"]
    assert "CICD4" in root_p["rules"]
    # opa_enforcing overrides allow_failure: false on .opa_base -> enforcing policy gate!
    assert "CICD5-MISSING-IAC-OPA-GATE" not in {f["rule_id"] for f in result["findings"]}

    child_p = by_path["ci/child-tf.yml"]
    assert "gpu_runner" in child_p["ai_signals"]
    assert "tofu" in child_p["deploys"]

    serialized = json.dumps(result)
    assert PLANTED_SECRETS[9] not in serialized
    assert PLANTED_SECRETS[10] not in serialized
    assert "tofu apply" not in serialized
