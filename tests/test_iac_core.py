from __future__ import annotations

import json
import re

from collectors.iac_core import match_declarations, parse_iac_files

EXPECTED_KEYS = {
    "cloud",
    "canonical_resource_type",
    "iac_format",
    "source_type",
    "name",
    "name_pattern",
    "resolved",
    "logical_id",
    "address",
    "file_path",
    "line",
    "repo_url",
    "commit_sha",
}


def test_terraform_hcl_aws_ai_resources() -> None:
    tf = """
resource "aws_bedrockagent_agent" "support" {
  agent_name = "support-bot"
  foundation_model = "anthropic.claude-3-5-sonnet-20241022-v2:0"
}

resource "aws_bedrockagent_knowledge_base" "docs" {
  name = "docs-kb"
}

resource "aws_bedrock_guardrail" "safety" {
  name = "pii-guardrail"
}

resource "aws_bedrock_custom_model" "tuned" {
  custom_model_name = "tuned-titan"
}

resource "aws_bedrock_provisioned_model_throughput" "pt" {
  provisioned_model_name = "prod-throughput"
}

resource "aws_bedrock_inference_profile" "prof" {
  name = "eu-inference-profile"
}

resource "aws_bedrockagent_flow" "triage" {
  name = "triage-flow"
}

resource "aws_bedrockagentcore_agent_runtime" "rt" {
  agent_runtime_name = "core-runtime"
}

resource "aws_bedrockagentcore_gateway" "gw" {
  name = "core-gateway"
}

resource "aws_bedrockagentcore_memory" "mem" {
  name = "core-memory"
}

resource "aws_sagemaker_endpoint" "ep" {
  name = "fraud-endpoint"
}

resource "aws_sagemaker_model" "mdl" {
  name = "fraud-model"
}

resource "aws_sagemaker_notebook_instance" "nb" {
  name = "research-nb"
}

resource "aws_sagemaker_domain" "dom" {
  domain_name = "ml-studio"
}

resource "aws_sagemaker_pipeline" "pipe" {
  pipeline_name = "retrain-pipe"
}
"""
    decls = parse_iac_files(
        [{"path": "infra/aws/main.tf", "text": tf}],
        repo_url="https://github.com/acme/ai-infra",
        commit_sha="abc1234",
    )

    assert len(decls) == 15
    for d in decls:
        assert set(d.keys()) == EXPECTED_KEYS
        assert d["cloud"] == "aws"
        assert d["iac_format"] == "terraform"
        assert d["resolved"] is True
        assert d["name_pattern"] == ""
        assert d["logical_id"] == ""
        assert d["file_path"] == "infra/aws/main.tf"
        assert isinstance(d["line"], int) and d["line"] >= 1
        assert d["repo_url"] == "https://github.com/acme/ai-infra"
        assert d["commit_sha"] == "abc1234"

    by_addr = {d["address"]: d for d in decls}
    assert by_addr["aws_bedrockagent_agent.support"]["canonical_resource_type"] == "AWS::Bedrock::Agent"
    assert by_addr["aws_bedrockagent_agent.support"]["name"] == "support-bot"
    assert by_addr["aws_bedrockagent_knowledge_base.docs"]["canonical_resource_type"] == "AWS::Bedrock::KnowledgeBase"
    assert by_addr["aws_bedrock_guardrail.safety"]["canonical_resource_type"] == "AWS::Bedrock::Guardrail"
    assert by_addr["aws_bedrock_custom_model.tuned"]["canonical_resource_type"] == "AWS::Bedrock::CustomModel"
    assert by_addr["aws_bedrock_custom_model.tuned"]["name"] == "tuned-titan"
    assert (
        by_addr["aws_bedrock_provisioned_model_throughput.pt"]["canonical_resource_type"]
        == "AWS::Bedrock::ProvisionedModelThroughput"
    )
    assert by_addr["aws_bedrock_provisioned_model_throughput.pt"]["name"] == "prod-throughput"
    assert (
        by_addr["aws_bedrock_inference_profile.prof"]["canonical_resource_type"]
        == "AWS::Bedrock::ApplicationInferenceProfile"
    )
    assert by_addr["aws_bedrockagent_flow.triage"]["canonical_resource_type"] == "AWS::Bedrock::Flow"
    assert by_addr["aws_bedrockagentcore_agent_runtime.rt"]["canonical_resource_type"] == "AWS::BedrockAgentCore::Runtime"
    assert by_addr["aws_bedrockagentcore_agent_runtime.rt"]["name"] == "core-runtime"
    assert by_addr["aws_bedrockagentcore_gateway.gw"]["canonical_resource_type"] == "AWS::BedrockAgentCore::Gateway"
    assert by_addr["aws_bedrockagentcore_memory.mem"]["canonical_resource_type"] == "AWS::BedrockAgentCore::Memory"
    assert by_addr["aws_sagemaker_endpoint.ep"]["canonical_resource_type"] == "AWS::SageMaker::Endpoint"
    assert by_addr["aws_sagemaker_model.mdl"]["canonical_resource_type"] == "AWS::SageMaker::Model"
    assert by_addr["aws_sagemaker_notebook_instance.nb"]["canonical_resource_type"] == "AWS::SageMaker::NotebookInstance"
    assert by_addr["aws_sagemaker_domain.dom"]["canonical_resource_type"] == "AWS::SageMaker::Domain"
    assert by_addr["aws_sagemaker_domain.dom"]["name"] == "ml-studio"
    assert by_addr["aws_sagemaker_pipeline.pipe"]["canonical_resource_type"] == "AWS::SageMaker::Pipeline"
    assert by_addr["aws_sagemaker_pipeline.pipe"]["name"] == "retrain-pipe"


def test_terraform_hcl_azure_and_gcp_ai_resources() -> None:
    azure_tf = """
resource "azurerm_cognitive_account" "aoai" {
  name = "aoai-prod"
  kind = "OpenAI"
}
resource "azurerm_ai_services" "ais" {
  name = "ais-prod"
}
resource "azurerm_ai_foundry" "hub" {
  name = "foundry-hub"
}
resource "azurerm_machine_learning_workspace" "mlw" {
  name = "mlw-prod"
}
resource "azurerm_search_service" "srch" {
  name = "search-prod"
}
"""
    gcp_tf = """
resource "google_vertex_ai_endpoint" "ep" {
  display_name = "vertex-chat-ep"
}
resource "google_vertex_ai_reasoning_engine" "agent" {
  display_name = "reasoning-agent"
}
resource "google_vertex_ai_index" "idx" {
  display_name = "vec-index"
}
resource "google_vertex_ai_index_endpoint" "idx_ep" {
  display_name = "vec-index-ep"
}
resource "google_vertex_ai_dataset" "ds" {
  display_name = "train-dataset"
}
resource "google_discovery_engine_search_engine" "search" {
  display_name = "enterprise-search"
  engine_id    = "enterprise-search-id"
}
resource "google_discovery_engine_chat_engine" "chat" {
  display_name = "enterprise-chat"
}
resource "google_discovery_engine_data_store" "store" {
  display_name  = "kb-datastore"
  data_store_id = "kb-ds-id"
}
resource "google_model_armor_template" "armor" {
  template_id = "strict-armor"
}
"""
    decls = parse_iac_files(
        [
            {"path": "infra/azure/ai.tf", "text": azure_tf},
            {"path": "infra/gcp/vertex.tf", "text": gcp_tf},
        ]
    )

    az = {d["address"]: d for d in decls if d["cloud"] == "azure"}
    assert len(az) == 5
    assert az["azurerm_cognitive_account.aoai"]["canonical_resource_type"] == "Microsoft.CognitiveServices/accounts"
    assert az["azurerm_ai_services.ais"]["canonical_resource_type"] == "Microsoft.CognitiveServices/accounts"
    assert az["azurerm_ai_foundry.hub"]["canonical_resource_type"] == "Microsoft.MachineLearningServices/workspaces"
    assert (
        az["azurerm_machine_learning_workspace.mlw"]["canonical_resource_type"]
        == "Microsoft.MachineLearningServices/workspaces"
    )
    assert az["azurerm_search_service.srch"]["canonical_resource_type"] == "Microsoft.Search/searchServices"

    gcp = {d["address"]: d for d in decls if d["cloud"] == "gcp"}
    assert len(gcp) == 9
    assert gcp["google_vertex_ai_endpoint.ep"]["canonical_resource_type"] == "google_vertex_ai_endpoint"
    assert gcp["google_vertex_ai_endpoint.ep"]["name"] == "vertex-chat-ep"
    assert gcp["google_vertex_ai_reasoning_engine.agent"]["canonical_resource_type"] == "google_vertex_ai_reasoning_engine"
    assert gcp["google_vertex_ai_index.idx"]["canonical_resource_type"] == "google_vertex_ai_index"
    assert gcp["google_vertex_ai_index_endpoint.idx_ep"]["canonical_resource_type"] == "google_vertex_ai_index_endpoint"
    assert gcp["google_vertex_ai_dataset.ds"]["canonical_resource_type"] == "google_vertex_ai_dataset"
    assert gcp["google_discovery_engine_search_engine.search"]["canonical_resource_type"] == "google_discovery_engine_search_engine"
    assert gcp["google_discovery_engine_chat_engine.chat"]["canonical_resource_type"] == "google_discovery_engine_chat_engine"
    assert gcp["google_discovery_engine_data_store.store"]["canonical_resource_type"] == "google_discovery_engine_data_store"
    assert gcp["google_model_armor_template.armor"]["canonical_resource_type"] == "google_model_armor_template"
    assert gcp["google_model_armor_template.armor"]["name"] == "strict-armor"


def test_terraform_hcl_module_blocks_ai_and_non_ai() -> None:
    tf = """
module "bedrock_platform" {
  source = "aws-ia/bedrock/aws"
  version = "1.0.0"
}

module "azure_openai" {
  source = "Azure/avm-res-cognitiveservices-account/azurerm"
}

module "foundry_stack" {
  source = "./modules/ai-foundry"
}

module "vertex_inference" {
  source = "terraform-google-modules/vertex-ai/google"
}

module "sagemaker_studio" {
  source = "./modules/sagemaker-domain"
}

module "networking_vpc" {
  source = "terraform-aws-modules/vpc/aws"
}
"""
    decls = parse_iac_files([{"path": "infra/modules.tf", "text": tf}])

    assert len(decls) == 5
    by_addr = {d["address"]: d for d in decls}
    assert "module.networking_vpc" not in by_addr

    for addr, expected_cloud in [
        ("module.bedrock_platform", "aws"),
        ("module.azure_openai", "azure"),
        ("module.foundry_stack", "azure"),
        ("module.vertex_inference", "gcp"),
        ("module.sagemaker_studio", "aws"),
    ]:
        entry = by_addr[addr]
        assert entry["iac_format"] == "terraform"
        assert entry["canonical_resource_type"] == "terraform_module"
        assert entry["cloud"] == expected_cloud
        assert entry["name"] == addr.split(".", 1)[1]


def test_terraform_hcl_interpolated_names_and_pattern_matching() -> None:
    tf = """
resource "aws_bedrockagent_agent" "env_agent" {
  agent_name = "support-${var.env}-agent"
  tags = {
    name = "should-not-override"
  }
}

resource "aws_bedrockagent_agent" "var_only" {
  agent_name = var.agent_name
}
"""
    decls = parse_iac_files([{"path": "infra/main.tf", "text": tf}])
    by_addr = {d["address"]: d for d in decls}

    env_agent = by_addr["aws_bedrockagent_agent.env_agent"]
    assert env_agent["resolved"] is False
    assert env_agent["name"] == ""
    assert env_agent["name_pattern"] != ""
    assert re.fullmatch(env_agent["name_pattern"], "support-prod-agent")
    assert not re.fullmatch(env_agent["name_pattern"], "billing-prod-agent")

    var_only = by_addr["aws_bedrockagent_agent.var_only"]
    assert var_only["resolved"] is False
    assert var_only["name"] == ""
    assert var_only["name_pattern"] == ""

    hits = match_declarations(
        decls,
        cloud="aws",
        resource_type="AWS::Bedrock::Agent",
        name="support-staging-agent",
    )
    assert len(hits) == 1
    assert hits[0]["address"] == "aws_bedrockagent_agent.env_agent"


def test_terraform_tf_json_format() -> None:
    tf_json = json.dumps(
        {
            "resource": {
                "azurerm_cognitive_account": {
                    "openai": {"name": "aoai-json-prod", "kind": "OpenAI"}
                },
                "aws_sagemaker_endpoint": {
                    "ep": [{"name": "sm-${var.env}-ep"}]
                },
            },
            "module": {
                "openai_mod": {"source": "./modules/openai-gateway"}
            },
        }
    )
    decls = parse_iac_files([{"path": "infra/main.tf.json", "text": tf_json}])

    assert len(decls) == 3
    by_addr = {d["address"]: d for d in decls}
    assert by_addr["azurerm_cognitive_account.openai"]["iac_format"] == "terraform"
    assert by_addr["azurerm_cognitive_account.openai"]["name"] == "aoai-json-prod"
    assert by_addr["azurerm_cognitive_account.openai"]["resolved"] is True

    assert by_addr["aws_sagemaker_endpoint.ep"]["resolved"] is False
    assert by_addr["aws_sagemaker_endpoint.ep"]["name"] == ""
    assert re.fullmatch(by_addr["aws_sagemaker_endpoint.ep"]["name_pattern"], "sm-dev-ep")

    assert by_addr["module.openai_mod"]["canonical_resource_type"] == "terraform_module"


def test_terraform_plan_json_with_child_modules() -> None:
    plan = {
        "format_version": "1.2",
        "terraform_version": "1.9.0",
        "planned_values": {
            "root_module": {
                "resources": [
                    {
                        "address": "aws_bedrockagent_agent.root_agent",
                        "type": "aws_bedrockagent_agent",
                        "name": "root_agent",
                        "values": {"agent_name": "root-support-agent"},
                    }
                ],
                "child_modules": [
                    {
                        "address": "module.vertex",
                        "resources": [
                            {
                                "address": "module.vertex.google_vertex_ai_endpoint.chat",
                                "type": "google_vertex_ai_endpoint",
                                "name": "chat",
                                "values": {"display_name": "vertex-prod-chat"},
                            }
                        ],
                        "child_modules": [
                            {
                                "address": "module.vertex.module.nested",
                                "resources": [
                                    {
                                        "address": "module.vertex.module.nested.azurerm_search_service.kb",
                                        "type": "azurerm_search_service",
                                        "name": "kb",
                                        "values": {"name": None},
                                    }
                                ],
                            }
                        ],
                    }
                ],
            }
        },
    }
    decls = parse_iac_files([{"path": "plans/plan.json", "text": json.dumps(plan)}])

    assert len(decls) == 3
    by_addr = {d["address"]: d for d in decls}

    root_agent = by_addr["aws_bedrockagent_agent.root_agent"]
    assert root_agent["iac_format"] == "terraform_plan"
    assert root_agent["cloud"] == "aws"
    assert root_agent["canonical_resource_type"] == "AWS::Bedrock::Agent"
    assert root_agent["name"] == "root-support-agent"
    assert root_agent["resolved"] is True

    vertex = by_addr["module.vertex.google_vertex_ai_endpoint.chat"]
    assert vertex["iac_format"] == "terraform_plan"
    assert vertex["cloud"] == "gcp"
    assert vertex["canonical_resource_type"] == "google_vertex_ai_endpoint"
    assert vertex["name"] == "vertex-prod-chat"
    assert vertex["resolved"] is True

    nested = by_addr["module.vertex.module.nested.azurerm_search_service.kb"]
    assert nested["iac_format"] == "terraform_plan"
    assert nested["cloud"] == "azure"
    assert nested["canonical_resource_type"] == "Microsoft.Search/searchServices"
    assert nested["name"] == ""
    assert nested["resolved"] is False


def test_bicep_resources_skips_existing_and_handles_nested_children() -> None:
    bicep = """
param env string = 'prod'

resource existingAccount 'Microsoft.CognitiveServices/accounts@2024-10-01' existing = {
  name: 'shared-existing-aoai'

  resource existingChild 'deployments@2024-10-01' existing = {
    name: 'old-deployment'
  }

  resource managedChildOnExisting 'deployments@2024-10-01' = {
    name: 'gpt-4o-mini'
  }
}

resource aoai 'Microsoft.CognitiveServices/accounts@2024-10-01' = {
  sku: {
    name: 'S0'
  }
  name: 'aoai-${env}-eastus'
  location: 'eastus'

  resource gpt4 'deployments@2024-10-01' = {
    name: 'gpt-4o'
  }

  resource proj 'projects@2025-04-01-preview' = {
    name: 'customer-support'
  }
}

resource mlw 'Microsoft.MachineLearningServices/workspaces@2024-04-01' = {
  name: 'mlw-prod'

  resource ep 'onlineEndpoints@2024-04-01' = {
    name: 'scoring-ep'
  }
}

resource srch 'Microsoft.Search/searchServices@2024-06-01-preview' = {
  name: 'ai-search-prod'
}

resource bot 'Microsoft.BotService/botServices@2022-09-15' = {
  name: 'helpdesk-bot'
}
"""
    decls = parse_iac_files([{"path": "infra/ai.bicep", "text": bicep}])

    names = [d["name"] for d in decls]
    assert "shared-existing-aoai" not in names
    assert "old-deployment" not in names

    # Expected: managedChildOnExisting, aoai (interpolated), gpt4, proj, mlw, ep, srch, bot = 8
    assert len(decls) == 8
    assert all(d["cloud"] == "azure" and d["iac_format"] == "bicep" for d in decls)

    by_type_and_name = {(d["canonical_resource_type"], d["name"]): d for d in decls}
    assert ("Microsoft.CognitiveServices/accounts/deployments", "gpt-4o-mini") in by_type_and_name
    assert ("Microsoft.CognitiveServices/accounts/deployments", "gpt-4o") in by_type_and_name
    assert ("Microsoft.CognitiveServices/accounts/projects", "customer-support") in by_type_and_name
    assert ("Microsoft.MachineLearningServices/workspaces", "mlw-prod") in by_type_and_name
    assert ("Microsoft.MachineLearningServices/workspaces/onlineEndpoints", "scoring-ep") in by_type_and_name
    assert ("Microsoft.Search/searchServices", "ai-search-prod") in by_type_and_name
    assert ("Microsoft.BotService/botServices", "helpdesk-bot") in by_type_and_name

    # Interpolated account must NOT pick up sku.name ('S0')
    acct = by_type_and_name[("Microsoft.CognitiveServices/accounts", "")]
    assert acct["resolved"] is False
    assert re.fullmatch(acct["name_pattern"], "aoai-prod-eastus")
    assert not re.fullmatch(acct["name_pattern"], "S0")


def test_arm_template_json_literal_nested_and_expressions() -> None:
    arm = {
        "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
        "contentVersion": "1.0.0.0",
        "resources": [
            {
                "type": "Microsoft.CognitiveServices/accounts",
                "apiVersion": "2024-10-01",
                "name": "arm-aoai-prod",
                "resources": [
                    {
                        "type": "deployments",
                        "apiVersion": "2024-10-01",
                        "name": "gpt-4o-arm",
                    }
                ],
            },
            {
                "type": "Microsoft.Search/searchServices",
                "apiVersion": "2024-06-01-preview",
                "name": "[concat('search-', parameters('env'), '-01')]",
            },
            {
                "type": "Microsoft.BotService/botServices",
                "apiVersion": "2022-09-15",
                "name": "[parameters('botName')]",
            },
            {
                "type": "Microsoft.CognitiveServices/accounts/projects",
                "apiVersion": "2025-04-01-preview",
                "name": "[concat(parameters('accountName'), '/proj-alpha')]",
            },
        ],
    }
    decls = parse_iac_files([{"path": "infra/template.json", "text": json.dumps(arm)}])

    assert len(decls) == 5
    assert all(d["cloud"] == "azure" and d["iac_format"] == "arm" for d in decls)

    by_type = {d["canonical_resource_type"]: d for d in decls}
    assert by_type["Microsoft.CognitiveServices/accounts"]["name"] == "arm-aoai-prod"
    assert by_type["Microsoft.CognitiveServices/accounts"]["resolved"] is True
    assert by_type["Microsoft.CognitiveServices/accounts/deployments"]["name"] == "gpt-4o-arm"
    assert by_type["Microsoft.CognitiveServices/accounts/deployments"]["resolved"] is True

    search = by_type["Microsoft.Search/searchServices"]
    assert search["resolved"] is False
    assert search["name"] == ""
    assert re.fullmatch(search["name_pattern"], "search-prod-01")
    assert not re.fullmatch(search["name_pattern"], "other-prod-01")

    bot = by_type["Microsoft.BotService/botServices"]
    assert bot["resolved"] is False
    assert bot["name"] == ""
    assert bot["name_pattern"] == ""

    proj = by_type["Microsoft.CognitiveServices/accounts/projects"]
    assert proj["resolved"] is False
    assert proj["name"] == ""
    assert re.fullmatch(proj["name_pattern"], "proj-alpha")


def test_cloudformation_yaml_short_form_tags_and_cdk_json() -> None:
    cfn_yaml = """
AWSTemplateFormatVersion: '2010-09-09'
Parameters:
  Env:
    Type: String
Resources:
  SupportAgent:
    Type: AWS::Bedrock::Agent
    Properties:
      AgentName: !Sub "support-${Env}-agent"
      AgentResourceRoleArn: !GetAtt AgentRole.Arn
  KnowledgeBase:
    Type: AWS::Bedrock::KnowledgeBase
    Properties:
      Name: !Ref Env
  Guardrail:
    Type: AWS::Bedrock::Guardrail
    Properties:
      Name: prod-guardrail
  CoreRuntime:
    Type: AWS::BedrockAgentCore::Runtime
    Properties:
      AgentRuntimeName: !Join ["-", ["core", !Ref Env, "rt"]]
  CoreMemory:
    Type: AWS::BedrockAgentCore::Memory
    Properties:
      Name: agent-memory
  SageEndpoint:
    Type: AWS::SageMaker::Endpoint
    Properties:
      EndpointName: sm-live-ep
"""
    cdk_json = json.dumps(
        {
            "Resources": {
                "CdkGateway1234": {
                    "Type": "AWS::BedrockAgentCore::Gateway",
                    "Properties": {"Name": "cdk-agent-gateway"},
                },
                "CdkModel5678": {
                    "Type": "AWS::SageMaker::Model",
                    "Properties": {"ModelName": {"Fn::Sub": "cdk-${Stage}-model"}},
                },
            }
        }
    )

    decls = parse_iac_files(
        [
            {"path": "infra/bedrock.yaml", "text": cfn_yaml},
            {"path": "cdk.out/AiStack.template.json", "text": cdk_json},
        ]
    )

    assert len(decls) == 8
    assert all(d["cloud"] == "aws" and d["iac_format"] == "cloudformation" for d in decls)

    by_lid = {d["logical_id"]: d for d in decls}
    assert by_lid["Guardrail"]["name"] == "prod-guardrail"
    assert by_lid["Guardrail"]["resolved"] is True

    agent = by_lid["SupportAgent"]
    assert agent["canonical_resource_type"] == "AWS::Bedrock::Agent"
    assert agent["resolved"] is False
    assert agent["name"] == ""
    assert re.fullmatch(agent["name_pattern"], "support-prod-agent")

    kb = by_lid["KnowledgeBase"]
    assert kb["canonical_resource_type"] == "AWS::Bedrock::KnowledgeBase"
    assert kb["resolved"] is False
    assert kb["name"] == ""
    assert kb["name_pattern"] == ""

    rt = by_lid["CoreRuntime"]
    assert rt["canonical_resource_type"] == "AWS::BedrockAgentCore::Runtime"
    assert rt["resolved"] is False
    assert re.fullmatch(rt["name_pattern"], "core-prod-rt")

    assert by_lid["CoreMemory"]["canonical_resource_type"] == "AWS::BedrockAgentCore::Memory"
    assert by_lid["CoreMemory"]["name"] == "agent-memory"
    assert by_lid["SageEndpoint"]["canonical_resource_type"] == "AWS::SageMaker::Endpoint"
    assert by_lid["SageEndpoint"]["name"] == "sm-live-ep"

    assert by_lid["CdkGateway1234"]["file_path"] == "cdk.out/AiStack.template.json"
    assert by_lid["CdkGateway1234"]["name"] == "cdk-agent-gateway"
    assert by_lid["CdkModel5678"]["resolved"] is False
    assert re.fullmatch(by_lid["CdkModel5678"]["name_pattern"], "cdk-prod-model")


def test_non_ai_compute_resources_are_not_emitted() -> None:
    tf = """
resource "aws_lambda_function" "fn" {
  function_name = "chat-handler"
}
resource "google_cloud_run_v2_service" "svc" {
  name = "chat-api"
}
resource "google_cloudfunctions2_function" "gcf" {
  name = "chat-fn"
}
resource "azurerm_container_app" "ca" {
  name = "chat-container"
}
"""
    bicep = """
resource app 'Microsoft.App/containerApps@2024-03-01' = {
  name: 'chat-container'
}
"""
    cfn = """
AWSTemplateFormatVersion: '2010-09-09'
Resources:
  Fn:
    Type: AWS::Lambda::Function
    Properties:
      FunctionName: chat-handler
  SamFn:
    Type: AWS::Serverless::Function
    Properties:
      FunctionName: sam-chat
"""
    decls = parse_iac_files(
        [
            {"path": "infra/compute.tf", "text": tf},
            {"path": "infra/app.bicep", "text": bicep},
            {"path": "infra/lambda.yaml", "text": cfn},
        ]
    )
    assert decls == []


def test_malformed_and_non_iac_files_never_raise() -> None:
    files = [
        {"path": "broken/bad.tf", "text": 'resource "aws_bedrockagent_agent" "x" { agent_name = "unterminated\n{{{'},
        {"path": "broken/bad.tf.json", "text": "{not valid json"},
        {"path": "broken/bad_plan.json", "text": "[1, 2, 3]"},
        {"path": "broken/bad.yaml", "text": "Resources:\n  Bad: [\n    unclosed"},
        {"path": "broken/bad.bicep", "text": "resource x 'Microsoft.CognitiveServices/accounts@2024' = {"},
        {"path": "app/main.py", "text": "import openai\nprint('hello')"},
        {"path": "package.json", "text": '{"name": "web", "dependencies": {"openai": "^4.0.0"}}'},
        {"path": "docs/notes.yaml", "text": "title: just a yaml doc\nitems: [a, b]"},
        {"path": "empty.json", "text": ""},
    ]
    decls = parse_iac_files(files)
    assert isinstance(decls, list)


def test_match_declarations_is_type_safe_and_cloud_safe() -> None:
    azure_bicep = """
resource srch 'Microsoft.Search/searchServices@2024-06-01-preview' = {
  name: 'chat'
}
"""
    aws_tf = """
resource "aws_bedrock_guardrail" "gr" {
  name = "chat"
}
resource "aws_bedrockagent_agent" "ag" {
  agent_name = "chat"
}
resource "aws_bedrockagent_agent" "dyn" {
  agent_name = "chat-${var.env}"
}
"""
    decls = parse_iac_files(
        [
            {"path": "infra/search.bicep", "text": azure_bicep},
            {"path": "infra/aws.tf", "text": aws_tf},
        ]
    )

    # Azure search named "chat" MUST NOT match AWS Bedrock Agent named "chat"
    azure_only = [d for d in decls if d["cloud"] == "azure"]
    assert match_declarations(azure_only, cloud="aws", resource_type="AWS::Bedrock::Agent", name="chat") == []

    # Matching AWS::Bedrock::Agent named "chat" returns ONLY the Bedrock agent, not the guardrail or Azure search
    aws_hits = match_declarations(decls, cloud="aws", resource_type="AWS::Bedrock::Agent", name="chat")
    assert len(aws_hits) == 1
    assert aws_hits[0]["cloud"] == "aws"
    assert aws_hits[0]["canonical_resource_type"] == "AWS::Bedrock::Agent"
    assert aws_hits[0]["address"] == "aws_bedrockagent_agent.ag"

    # Matching via TF source type spelling still enforces cloud & canonical type safety
    tf_spell_hits = match_declarations(decls, cloud="aws", resource_type="aws_bedrockagent_agent", name="chat-prod")
    assert len(tf_spell_hits) == 1
    assert tf_spell_hits[0]["address"] == "aws_bedrockagent_agent.dyn"

    # Wrong cloud with matching type/name never matches
    assert match_declarations(decls, cloud="gcp", resource_type="AWS::Bedrock::Agent", name="chat") == []

    # Cross-format canonical match: TF azurerm_cognitive_account matches lowercase ARM type
    tf_az = parse_iac_files(
        [{"path": "infra/az.tf", "text": 'resource "azurerm_cognitive_account" "a" {\n  name = "aoai-main"\n}\n'}]
    )
    az_hits = match_declarations(
        tf_az,
        cloud="azure",
        resource_type="microsoft.cognitiveservices/accounts",
        name="aoai-main",
    )
    assert len(az_hits) == 1
    assert az_hits[0]["address"] == "azurerm_cognitive_account.a"


def test_cloudformation_additional_bedrock_and_sagemaker_types() -> None:
    cfn_yaml = """
AWSTemplateFormatVersion: '2010-09-09'
Resources:
  FlowRes:
    Type: AWS::Bedrock::Flow
    Properties:
      Name: intake-flow
  ProfileRes:
    Type: AWS::Bedrock::ApplicationInferenceProfile
    Properties:
      InferenceProfileName: app-profile
  NbRes:
    Type: AWS::SageMaker::NotebookInstance
    Properties:
      NotebookInstanceName: ds-notebook
  DomRes:
    Type: AWS::SageMaker::Domain
    Properties:
      DomainName: studio-domain
  PipeRes:
    Type: AWS::SageMaker::Pipeline
    Properties:
      PipelineName: train-pipeline
"""
    decls = parse_iac_files([{"path": "infra/stack.yml", "text": cfn_yaml}])
    by_lid = {d["logical_id"]: d for d in decls}
    assert len(by_lid) == 5
    assert by_lid["FlowRes"]["canonical_resource_type"] == "AWS::Bedrock::Flow"
    assert by_lid["FlowRes"]["name"] == "intake-flow"
    assert by_lid["ProfileRes"]["canonical_resource_type"] == "AWS::Bedrock::ApplicationInferenceProfile"
    assert by_lid["ProfileRes"]["name"] == "app-profile"
    assert by_lid["NbRes"]["canonical_resource_type"] == "AWS::SageMaker::NotebookInstance"
    assert by_lid["DomRes"]["canonical_resource_type"] == "AWS::SageMaker::Domain"
    assert by_lid["PipeRes"]["canonical_resource_type"] == "AWS::SageMaker::Pipeline"


def test_terraform_plan_json_resource_changes_fallback() -> None:
    plan = {
        "terraform_version": "1.9.0",
        "resource_changes": [
            {
                "address": "google_model_armor_template.default",
                "type": "google_model_armor_template",
                "name": "default",
                "change": {"after": {"template_id": "prod-armor"}},
            }
        ],
    }
    decls = parse_iac_files([{"path": "tfplan.json", "text": json.dumps(plan)}])
    assert len(decls) == 1
    assert decls[0]["iac_format"] == "terraform_plan"
    assert decls[0]["cloud"] == "gcp"
    assert decls[0]["canonical_resource_type"] == "google_model_armor_template"
    assert decls[0]["name"] == "prod-armor"
    assert decls[0]["resolved"] is True


def test_file_path_normalized_to_relative_posix() -> None:
    tf = 'resource "aws_bedrock_guardrail" "g" {\n  name = "g1"\n}\n'
    cdk = json.dumps(
        {"Resources": {"Ep": {"Type": "AWS::SageMaker::Endpoint", "Properties": {"EndpointName": "ep1"}}}}
    )
    bicep = "resource s 'Microsoft.Search/searchServices@2024-06-01-preview' = {\n  name: 's1'\n}\n"

    decls = parse_iac_files(
        [
            {"path": r"infra\aws\bedrock.tf", "text": tf},
            {"path": r".\cdk.out\Stack.template.json", "text": cdk},
            {"path": r"/infra/azure/search.bicep", "text": bicep},
        ]
    )

    paths = {d["name"]: d["file_path"] for d in decls}
    assert paths["g1"] == "infra/aws/bedrock.tf"
    assert paths["ep1"] == "cdk.out/Stack.template.json"
    assert paths["s1"] == "infra/azure/search.bicep"
    for p in paths.values():
        assert "\\" not in p
        assert not p.startswith("/")


def test_privacy_no_secret_values_or_prompts_in_output() -> None:
    secrets = [
        "PLANTED_TF_API_KEY_SECRET_11111",
        "PLANTED_PROMPT_TEXT_SECRET_22222",
        "PLANTED_MOD_URL_TOKEN_33333",
        "PLANTED_PLAN_SECRET_44444",
        "PLANTED_BICEP_SECRET_55555",
        "PLANTED_ARM_SECRET_66666",
        "PLANTED_CFN_NOECHO_SECRET_77777",
        "PLANTED_CFN_PROMPT_SECRET_88888",
    ]
    tf = f"""
resource "aws_bedrockagent_agent" "sec_agent" {{
  agent_name  = "sec-agent"
  instruction = "{secrets[1]}"
  tags = {{
    api_key = "{secrets[0]}"
  }}
}}

module "bedrock_mod" {{
  source = "git::https://x-access-token:{secrets[2]}@github.com/acme/terraform-aws-bedrock.git?ref=main&token={secrets[2]}"
}}
"""
    plan = json.dumps(
        {
            "planned_values": {
                "root_module": {
                    "resources": [
                        {
                            "address": "azurerm_cognitive_account.aoai",
                            "type": "azurerm_cognitive_account",
                            "name": "aoai",
                            "values": {
                                "name": "aoai-sec",
                                "primary_access_key": secrets[3],
                            },
                        }
                    ]
                }
            }
        }
    )
    bicep = f"""
@secure()
param apiKey string = '{secrets[4]}'
resource aoai 'Microsoft.CognitiveServices/accounts@2024-10-01' = {{
  name: 'bicep-aoai'
  properties: {{
    customSubDomainName: 'bicep-aoai'
    apiProperties: {{
      qnaAzureSearchEndpointKey: '{secrets[4]}'
    }}
  }}
}}
"""
    arm = json.dumps(
        {
            "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
            "parameters": {"secretKey": {"type": "securestring", "defaultValue": secrets[5]}},
            "resources": [
                {
                    "type": "Microsoft.Search/searchServices",
                    "apiVersion": "2024-06-01-preview",
                    "name": "arm-search",
                    "properties": {"secretNote": secrets[5]},
                }
            ],
        }
    )
    cfn = f"""
AWSTemplateFormatVersion: '2010-09-09'
Parameters:
  ApiKey:
    Type: String
    NoEcho: true
    Default: "{secrets[6]}"
Resources:
  Agent:
    Type: AWS::Bedrock::Agent
    Properties:
      AgentName: cfn-sec-agent
      Instruction: "{secrets[7]}"
"""

    decls = parse_iac_files(
        [
            {"path": "infra/main.tf", "text": tf},
            {"path": "infra/plan.json", "text": plan},
            {"path": "infra/ai.bicep", "text": bicep},
            {"path": "infra/template.json", "text": arm},
            {"path": "infra/cfn.yaml", "text": cfn},
        ]
    )

    assert len(decls) == 6
    serialized = json.dumps(decls)
    for secret in secrets:
        assert secret not in serialized


def test_module_source_drops_credentials_even_when_url_parsing_fails() -> None:
    from collectors.iac_core import _sanitize_module_source

    for src in (
        "https://u:tok123@host:abc/x",
        "git::https://u:tok123@host:abc/repo.git?ref=v1",
        "https://u:tok123@example.com/mod.zip",
    ):
        assert "tok123" not in _sanitize_module_source(src)
