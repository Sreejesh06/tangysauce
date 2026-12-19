from __future__ import annotations

import json
import re

from analyzer.iac_drift import evaluate_iac_drift
from collectors.iac_core import match_declarations, parse_compute_iac_files, parse_iac_files
from models import DiscoveredWorkload


def _make_workload(
    *,
    name: str,
    cloud: str = "azure",
    resource_type: str = "microsoft.cognitiveservices/accounts",
    local_auth_enabled: bool | None = None,
    raw_evidence: dict | None = None,
) -> DiscoveredWorkload:
    return DiscoveredWorkload(
        id=f"{cloud}-{name}",
        name=name,
        resource_id=f"/subscriptions/sub-1/resourceGroups/rg-1/providers/{resource_type}/{name}",
        resource_type=resource_type,
        location="eastus",
        workload_kind="NATIVE_MODEL_SERVICE",
        cloud=cloud,
        local_auth_enabled=local_auth_enabled,
        raw_evidence=raw_evidence or {},
    )


# ---------------------------------------------------------------------------
# 1. Safe .tfvars / .tfvars.json resolution & precedence
# ---------------------------------------------------------------------------


def test_tfvars_precedence_and_boolean_resolution() -> None:
    files = [
        {
            "path": "infra/variables.tf",
            "text": (
                'variable "env" {\n  default = "default"\n}\n'
                'variable "org" {\n  default = "acme"\n}\n'
                'variable "disable_local_auth" {\n  default = false\n}\n'
            ),
        },
        {
            "path": "infra/terraform.tfvars",
            "text": 'env = "tf"\norg = "from-tf"\n',
        },
        {
            "path": "infra/terraform.tfvars.json",
            "text": json.dumps({"env": "tf-json"}),
        },
        {
            "path": "infra/01.auto.tfvars",
            "text": 'env = "auto-1"\n',
        },
        {
            "path": "infra/02.auto.tfvars",
            "text": 'env = "auto-2"\ndisable_local_auth = true\n',
        },
        {
            "path": "infra/03.auto.tfvars.json",
            "text": json.dumps({"env": "auto-json"}),
        },
        {
            "path": "infra/prod.tfvars",
            "text": 'env = "should-not-override-auto"\n',
        },
        {
            "path": "infra/main.tf",
            "text": (
                'resource "azurerm_cognitive_account" "aoai" {\n'
                '  name               = "${var.org}-${var.env}-aoai"\n'
                "  disable_local_auth = var.disable_local_auth\n"
                "}\n"
            ),
        },
    ]
    decls = parse_iac_files(files)
    assert len(decls) == 1
    d = decls[0]
    assert d["resolved"] is True
    assert d["name"] == "from-tf-auto-json-aoai"
    assert d["security_posture"]["local_auth_disabled"] is True


def test_tfvars_single_named_env_resolves_and_multi_env_builds_alternation() -> None:
    single_env = [
        {
            "path": "infra/main.tf",
            "text": (
                'resource "azurerm_cognitive_account" "aoai" {\n'
                '  name = "aispm-${var.env}-aoai"\n'
                "}\n"
            ),
        },
        {
            "path": "infra/prod.tfvars",
            "text": 'env = "prod"\n',
        },
    ]
    decls_single = parse_iac_files(single_env)
    assert len(decls_single) == 1
    assert decls_single[0]["resolved"] is True
    assert decls_single[0]["name"] == "aispm-prod-aoai"

    multi_env = [
        {
            "path": "infra/main.tf",
            "text": (
                'resource "azurerm_cognitive_account" "aoai" {\n'
                '  name = "aispm-${var.env}-aoai"\n'
                "}\n"
                'resource "aws_bedrockagent_agent" "fmt" {\n'
                '  agent_name = format("agent-%s-core", var.env)\n'
                "}\n"
            ),
        },
        {"path": "infra/dev.tfvars", "text": 'env = "dev"\n'},
        {"path": "infra/prod.tfvars.json", "text": json.dumps({"env": "prod"})},
    ]
    decls_multi = parse_iac_files(multi_env)
    by_addr = {d["address"]: d for d in decls_multi}
    aoai = by_addr["azurerm_cognitive_account.aoai"]
    assert aoai["resolved"] is False
    assert aoai["name"] == ""
    assert aoai["name_pattern"] == "^aispm-(?:dev|prod)-aoai$"
    assert re.fullmatch(aoai["name_pattern"], "aispm-dev-aoai")
    assert re.fullmatch(aoai["name_pattern"], "aispm-prod-aoai")
    assert not re.fullmatch(aoai["name_pattern"], "aispm-staging-aoai")

    fmt = by_addr["aws_bedrockagent_agent.fmt"]
    assert fmt["resolved"] is False
    assert fmt["name_pattern"] == "^agent-(?:dev|prod)-core$"


def test_tfvars_agreed_value_across_multiple_named_files_resolves() -> None:
    files = [
        {
            "path": "infra/main.tf",
            "text": (
                'resource "aws_bedrock_guardrail" "gr" {\n'
                '  name = "shared-${var.region}-gr"\n'
                "}\n"
            ),
        },
        {"path": "infra/dev.tfvars", "text": 'region = "us-east-1"\n'},
        {"path": "infra/prod.tfvars", "text": 'region = "us-east-1"\n'},
    ]
    decls = parse_iac_files(files)
    assert len(decls) == 1
    assert decls[0]["resolved"] is True
    assert decls[0]["name"] == "shared-us-east-1-gr"


def test_tfvars_secret_names_and_values_are_rejected() -> None:
    files = [
        {
            "path": "infra/main.tf",
            "text": (
                'resource "azurerm_cognitive_account" "a1" {\n'
                '  name = "aoai-${var.api_key}-1"\n'
                "}\n"
                'resource "azurerm_cognitive_account" "a2" {\n'
                '  name = "aoai-${var.sas_token}-2"\n'
                "}\n"
                'resource "azurerm_cognitive_account" "a3" {\n'
                '  name = "aoai-${var.conn_str}-3"\n'
                "}\n"
                'resource "azurerm_cognitive_account" "a4" {\n'
                '  name = "aoai-${var.openai_ref}-4"\n'
                "}\n"
                'resource "azurerm_cognitive_account" "a5" {\n'
                '  name = "aoai-${var.gh_ref}-5"\n'
                "}\n"
                'resource "azurerm_cognitive_account" "a6" {\n'
                '  name = "aoai-${var.aws_ref}-6"\n'
                "}\n"
                'resource "azurerm_cognitive_account" "a7" {\n'
                '  name = "aoai-${var.pem_ref}-7"\n'
                "}\n"
                'resource "azurerm_cognitive_account" "a8" {\n'
                '  name = "aoai-${var.connection_string}-8"\n'
                "}\n"
                'resource "azurerm_cognitive_account" "a9" {\n'
                '  name = "aoai-${var.client_secret}-9"\n'
                "}\n"
                'resource "azurerm_cognitive_account" "a10" {\n'
                '  name = "aoai-${var.password}-10"\n'
                "}\n"
                'resource "azurerm_cognitive_account" "a11" {\n'
                '  name = "aoai-${var.credential_name}-11"\n'
                "}\n"
            ),
        },
        {
            "path": "infra/terraform.tfvars",
            "text": (
                'api_key = "leak-api-key"\n'
                'sas_token = "leak-sas"\n'
                'conn_str = "leak-conn"\n'
                'connection_string = "leak-connection-string"\n'
                'client_secret = "leak-client-secret"\n'
                'password = "leak-password"\n'
                'credential_name = "leak-cred"\n'
                'openai_ref = "sk-proj-1234567890abcdefgh"\n'
                'gh_ref = "ghp_1234567890abcdefghijklmnop"\n'
                'aws_ref = "AKIA1234567890ABCDEF"\n'
                'pem_ref = "-----BEGIN PRIVATE KEY-----"\n'
            ),
        },
    ]
    decls = parse_iac_files(files)
    assert len(decls) == 11
    for d in decls:
        assert d["resolved"] is False
        assert d["name"] == ""
        for leak in (
            "leak-api-key",
            "leak-sas",
            "leak-conn",
            "leak-connection-string",
            "leak-client-secret",
            "leak-password",
            "leak-cred",
            "sk-proj-",
            "ghp_",
            "AKIA",
            "BEGIN",
        ):
            assert leak not in json.dumps(d)


# ---------------------------------------------------------------------------
# 2. Explicit-AI Kubernetes manifests & separate parse_compute_iac_files()
# ---------------------------------------------------------------------------


def test_k8s_ai_manifests_emitted_and_generic_workloads_excluded_from_parse_iac_files() -> None:
    k8s_yaml = """
apiVersion: serving.kserve.io/v1beta1
kind: InferenceService
metadata:
  name: llama-serving
  namespace: ml-prod
  labels:
    owner: ml-platform
spec: {}
---
apiVersion: ray.io/v1
kind: RayCluster
metadata:
  name: training-ray
  namespace: ml-prod
spec: {}
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: vllm-gateway
  namespace: ai
spec:
  template:
    spec:
      containers:
        - name: server
          image: vllm/vllm-openai:v0.6.0
---
apiVersion: apps/v1
kind: StatefulSet
metadata:
  name: gpu-worker
  namespace: ai
spec:
  template:
    spec:
      containers:
        - name: worker
          image: ghcr.io/acme/custom-inference:1.0
          resources:
            limits:
              nvidia.com/gpu: "2"
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: plain-web
  namespace: web
spec:
  template:
    spec:
      containers:
        - name: nginx
          image: nginx:1.27
"""
    k8s_list_json = json.dumps(
        {
            "apiVersion": "v1",
            "kind": "List",
            "items": [
                {
                    "apiVersion": "apps/v1",
                    "kind": "Deployment",
                    "metadata": {"name": "qdrant-vec"},
                    "spec": {
                        "template": {
                            "spec": {"containers": [{"name": "db", "image": "qdrant/qdrant:latest"}]}
                        }
                    },
                },
                {
                    "apiVersion": "batch/v1",
                    "kind": "Job",
                    "metadata": {"name": "nightly-etl"},
                    "spec": {
                        "template": {
                            "spec": {"containers": [{"name": "etl", "image": "python:3.12"}]}
                        }
                    },
                },
            ],
        }
    )
    files = [
        {"path": "k8s/ai.yaml", "text": k8s_yaml},
        {"path": "k8s/list.json", "text": k8s_list_json},
    ]

    ai_decls = parse_iac_files(files)
    ai_names = {d["name"] for d in ai_decls}
    assert ai_names == {"llama-serving", "training-ray", "vllm-gateway", "gpu-worker", "qdrant-vec"}
    assert "plain-web" not in ai_names
    assert "nightly-etl" not in ai_names

    # Cross-match K8s AI CRD cleanly without cross-kind false positives
    hits = match_declarations(
        ai_decls,
        cloud="kubernetes",
        resource_type="serving.kserve.io/v1beta1/InferenceService",
        name="llama-serving",
    )
    assert len(hits) == 1
    assert hits[0]["canonical_resource_type"] == "kubernetes/InferenceService"
    assert (
        match_declarations(ai_decls, cloud="kubernetes", resource_type="Deployment", name="llama-serving")
        == []
    )

    # Generic compute parser returns ONLY the non-explicit-AI K8s workloads
    compute_decls = parse_compute_iac_files(files)
    assert {d["name"] for d in compute_decls} == {"plain-web", "nightly-etl"}
    assert {d["canonical_resource_type"] for d in compute_decls} == {
        "kubernetes/Deployment",
        "kubernetes/Job",
    }


def test_parse_compute_iac_files_multicloud_and_excluded_from_parse_iac_files() -> None:
    files_map = {
        "aws/main.tf": (
            'resource "aws_lambda_function" "api" {\n'
            '  function_name = "chat-api"\n'
            "  vpc_config {\n"
            '    subnet_ids = ["subnet-123"]\n'
            "  }\n"
            '  kms_key_arn = "arn:aws:kms:us-east-1:123:key/abc"\n'
            "}\n"
            'resource "aws_ecs_service" "svc" {\n'
            '  name = "worker-svc"\n'
            "}\n"
            'resource "aws_ecs_task_definition" "td" {\n'
            '  family = "worker-task"\n'
            "}\n"
        ),
        "aws/sam.yaml": (
            "AWSTemplateFormatVersion: '2010-09-09'\n"
            "Resources:\n"
            "  SamFn:\n"
            "    Type: AWS::Serverless::Function\n"
            "    Properties:\n"
            "      FunctionName: sam-handler\n"
        ),
        "azure/main.tf": (
            'resource "azurerm_container_app" "ca" {\n  name = "agent-ca"\n}\n'
            'resource "azurerm_linux_web_app" "web" {\n  name = "agent-web"\n}\n'
            'resource "azurerm_linux_function_app" "fn" {\n  name = "agent-fn"\n}\n'
            'resource "azurerm_kubernetes_cluster" "aks" {\n  name = "agent-aks"\n}\n'
        ),
        "azure/apps.bicep": (
            "resource ca 'Microsoft.App/containerApps@2024-03-01' = {\n"
            "  name: 'bicep-ca'\n"
            "}\n"
            "resource aks 'Microsoft.ContainerService/managedClusters@2024-02-01' = {\n"
            "  name: 'bicep-aks'\n"
            "  properties: {\n"
            "    apiServerAccessProfile: {\n"
            "      enablePrivateCluster: true\n"
            "    }\n"
            "  }\n"
            "}\n"
        ),
        "gcp/main.tf": (
            'resource "google_cloud_run_v2_service" "cr" {\n'
            '  name    = "chat-run"\n'
            '  ingress = "INGRESS_TRAFFIC_INTERNAL_ONLY"\n'
            "}\n"
            'resource "google_cloudfunctions2_function" "gcf" {\n'
            '  name = "chat-gcf"\n'
            "}\n"
        ),
    }

    # Invariant: parse_iac_files MUST emit ZERO generic compute resources.
    file_list = [{"path": p, "text": t} for p, t in files_map.items()]
    assert parse_iac_files(file_list) == []

    # parse_compute_iac_files accepts Mapping[str, str] directly.
    compute = parse_compute_iac_files(files_map)
    by_name = {d["name"]: d for d in compute}
    assert {
        "chat-api",
        "worker-svc",
        "worker-task",
        "sam-handler",
        "agent-ca",
        "agent-web",
        "agent-fn",
        "agent-aks",
        "bicep-ca",
        "bicep-aks",
        "chat-run",
        "chat-gcf",
    } == set(by_name.keys())

    # Canonical cross-match against live resource_type spellings
    assert match_declarations(compute, cloud="aws", resource_type="AWS::Lambda::Function", name="chat-api")
    assert match_declarations(compute, cloud="aws", resource_type="AWS::Lambda::Function", name="sam-handler")
    assert match_declarations(compute, cloud="aws", resource_type="AWS::ECS::Service", name="worker-svc")
    assert match_declarations(compute, cloud="azure", resource_type="microsoft.app/containerapps", name="agent-ca")
    assert match_declarations(compute, cloud="azure", resource_type="microsoft.web/sites", name="agent-web")
    assert match_declarations(compute, cloud="azure", resource_type="microsoft.web/sites", name="agent-fn")
    assert match_declarations(
        compute,
        cloud="azure",
        resource_type="microsoft.containerservice/managedclusters",
        name="bicep-aks",
    )
    assert match_declarations(compute, cloud="gcp", resource_type="run.googleapis.com/Service", name="chat-run")
    assert match_declarations(
        compute, cloud="gcp", resource_type="cloudfunctions.googleapis.com/Function", name="chat-gcf"
    )
    # No cross-type false positive
    assert match_declarations(compute, cloud="gcp", resource_type="cloudfunctions.googleapis.com/Function", name="chat-run") == []
    assert by_name["chat-api"]["security_posture"] == {"network_isolated": True, "cmk_encrypted": True}
    assert by_name["bicep-aks"]["security_posture"] == {"network_isolated": True}
    assert by_name["chat-run"]["security_posture"] == {"public_network_access_disabled": True}


# ---------------------------------------------------------------------------
# 3. Declared security_posture & evaluate_iac_drift()
# ---------------------------------------------------------------------------


def test_security_posture_extraction_and_drift_detection() -> None:
    files = [
        {
            "path": "infra/azure/ai.bicep",
            "text": (
                "resource aoai 'Microsoft.CognitiveServices/accounts@2024-10-01' = {\n"
                "  name: 'aoai-prod'\n"
                "  properties: {\n"
                "    disableLocalAuth: true\n"
                "    publicNetworkAccess: 'Disabled'\n"
                "    networkAcls: {\n"
                "      defaultAction: 'Deny'\n"
                "    }\n"
                "    encryption: {\n"
                "      keySource: 'Microsoft.Keyvault'\n"
                "    }\n"
                "  }\n"
                "}\n"
            ),
        },
        {
            "path": "infra/aws/bedrock.yaml",
            "text": (
                "AWSTemplateFormatVersion: '2010-09-09'\n"
                "Resources:\n"
                "  Agent:\n"
                "    Type: AWS::Bedrock::Agent\n"
                "    Properties:\n"
                "      AgentName: support-agent\n"
                "      GuardrailConfiguration:\n"
                "        GuardrailIdentifier: gr-123\n"
                "      KmsKeyId: alias/bedrock-cmk\n"
            ),
        },
        {
            "path": "infra/azure/arm.json",
            "text": json.dumps(
                {
                    "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
                    "resources": [
                        {
                            "type": "Microsoft.CognitiveServices/accounts/deployments",
                            "name": "aoai-prod/gpt-4o",
                            "properties": {"raiPolicyName": "strict-safety"},
                        }
                    ],
                }
            ),
        },
        {
            "path": "infra/azure/minimal.tf",
            "text": (
                'resource "azurerm_cognitive_account" "minimal" {\n'
                '  name = "aoai-minimal"\n'
                "}\n"
            ),
        },
    ]
    decls = parse_iac_files(files)
    by_name = {d["name"]: d for d in decls}

    bicep_aoai = by_name["aoai-prod"]
    assert bicep_aoai["security_posture"] == {
        "local_auth_disabled": True,
        "public_network_access_disabled": True,
        "network_isolated": True,
        "cmk_encrypted": True,
    }

    # Live Azure workload contradicts local_auth_disabled, public_network_access_disabled, network_isolated.
    # CMK is unknown on live Azure arm_account -> MUST NOT emit false drift!
    wl_az = _make_workload(
        name="aoai-prod",
        cloud="azure",
        resource_type="microsoft.cognitiveservices/accounts",
        local_auth_enabled=True,
        raw_evidence={
            "arm_account": {
                "public_network_access": "Enabled",
                "disable_local_auth": False,
                "private_endpoint_connections": [],
            }
        },
    )
    drifts = evaluate_iac_drift(wl_az, bicep_aoai)
    drift_controls = {d["control"]: d for d in drifts}
    assert set(drift_controls.keys()) == {
        "local_auth_disabled",
        "public_network_access_disabled",
        "network_isolated",
    }
    assert drift_controls["local_auth_disabled"]["severity"] == "high"
    assert drift_controls["public_network_access_disabled"]["severity"] == "high"
    assert drift_controls["network_isolated"]["severity"] == "medium"
    for item in drifts:
        assert item["declared"] is True
        assert item["live"] is False
        assert item["iac_file"] == "infra/azure/ai.bicep"
        assert isinstance(item["iac_line"], int)
        assert item["summary"]

    # AWS Bedrock agent drift: declared guardrail_attached + cmk_encrypted, live missing guardrail & kms_key_id
    aws_agent = by_name["support-agent"]
    assert aws_agent["security_posture"] == {"guardrail_attached": True, "cmk_encrypted": True}
    wl_aws = _make_workload(
        name="support-agent",
        cloud="aws",
        resource_type="AWS::Bedrock::Agent",
        raw_evidence={"aws_resource": {"has_guardrail": False, "guardrail_id": "", "kms_key_id": ""}},
    )
    aws_drifts = evaluate_iac_drift(wl_aws, aws_agent)
    assert {d["control"] for d in aws_drifts} == {"guardrail_attached", "cmk_encrypted"}

    # ARM deployment declares raiPolicyName -> guardrail_attached
    assert by_name["gpt-4o"]["security_posture"] == {"guardrail_attached": True}

    # Negative test: omitted IaC properties produce ZERO false drift even on weakened live workload
    minimal = by_name["aoai-minimal"]
    assert "security_posture" not in minimal
    assert evaluate_iac_drift(wl_az, minimal) == []

    # Negative test: unknown live state (None / missing keys) produces ZERO false drift
    wl_unknown = _make_workload(
        name="aoai-prod",
        cloud="azure",
        resource_type="microsoft.cognitiveservices/accounts",
        local_auth_enabled=None,
        raw_evidence={"arm_account": {}},
    )
    assert evaluate_iac_drift(wl_unknown, bicep_aoai) == []

    # Compliant live state produces ZERO drift
    wl_compliant = _make_workload(
        name="aoai-prod",
        cloud="azure",
        resource_type="microsoft.cognitiveservices/accounts",
        local_auth_enabled=False,
        raw_evidence={
            "arm_account": {
                "public_network_access": "Disabled",
                "disable_local_auth": True,
                "private_endpoint_connections": [{"id": "pe-1"}],
            }
        },
    )
    assert evaluate_iac_drift(wl_compliant, bicep_aoai) == []


def test_discovery_engine_live_alias_matches_tf_search_and_chat_engines() -> None:
    files = [
        {
            "path": "gcp/engines.tf",
            "text": (
                'resource "google_discovery_engine_search_engine" "s" {\n'
                '  display_name = "corp-search"\n'
                "}\n"
                'resource "google_discovery_engine_chat_engine" "c" {\n'
                '  display_name = "corp-chat"\n'
                "}\n"
                'resource "google_notebooks_instance" "nb" {\n'
                '  name = "ml-nb"\n'
                "}\n"
            ),
        }
    ]
    decls = parse_iac_files(files)
    assert len(match_declarations(decls, cloud="gcp", resource_type="discoveryengine.googleapis.com/Engine", name="corp-search")) == 1
    assert len(match_declarations(decls, cloud="gcp", resource_type="discoveryengine.googleapis.com/Engine", name="corp-chat")) == 1
    assert len(match_declarations(decls, cloud="gcp", resource_type="notebooks.googleapis.com/Instance", name="ml-nb")) == 1
    # Must NOT cross-match a data store against a search engine
    assert match_declarations(decls, cloud="gcp", resource_type="discoveryengine.googleapis.com/DataStore", name="corp-search") == []


# ---------------------------------------------------------------------------
# 4. Child-module boolean & multi-env pattern propagation
# ---------------------------------------------------------------------------


def test_tf_child_module_bool_and_pattern_propagation_hcl_and_json() -> None:
    files = [
        {
            "path": "env/variables.tf",
            "text": (
                'variable "enable_local_auth" {\n  default = false\n}\n'
                'variable "public_enabled" {\n  default = true\n}\n'
            ),
        },
        {"path": "env/dev.tfvars", "text": 'env = "dev"\n'},
        {"path": "env/prod.tfvars", "text": 'env = "prod"\n'},
        {
            "path": "env/main.tf",
            "text": (
                'module "ai_hcl" {\n'
                '  source             = "../modules/ai"\n'
                "  env                = var.env\n"
                "  disable_local_auth = !var.enable_local_auth\n"
                "  public_enabled     = false\n"
                "  secret_flag        = true\n"
                "  token_enabled      = true\n"
                "}\n"
            ),
        },
        {
            "path": "env/json_caller.tf.json",
            "text": json.dumps(
                {
                    "module": {
                        "ai_json": {
                            "source": "../modules/ai",
                            "env": "${var.env}",
                            "disable_local_auth": "${!var.enable_local_auth}",
                            "public_enabled": False,
                        },
                        "ai_json_bare": {
                            "source": "../modules/ai",
                            "env": "var.env",
                            "disable_local_auth": True,
                            "public_enabled": "${var.public_enabled}",
                        },
                    }
                }
            ),
        },
        {
            "path": "modules/ai/variables.tf",
            "text": (
                'variable "env" {\n  default = "default"\n}\n'
                'variable "disable_local_auth" {\n  default = false\n}\n'
                'variable "public_enabled" {\n  default = true\n}\n'
                'variable "secret_flag" {\n  sensitive = true\n  default   = false\n}\n'
                'variable "token_enabled" {\n  default = false\n}\n'
            ),
        },
        {
            "path": "modules/ai/main.tf",
            "text": (
                'resource "azurerm_cognitive_account" "svc" {\n'
                '  name                          = "aoai-${var.env}-core"\n'
                "  local_auth_enabled            = !var.disable_local_auth\n"
                "  public_network_access_enabled = var.public_enabled\n"
                "}\n"
                'resource "azurerm_cognitive_account" "sens_blocked" {\n'
                '  name               = "aoai-sens-${var.env}"\n'
                "  disable_local_auth = var.secret_flag\n"
                "}\n"
                'resource "azurerm_cognitive_account" "sens_name_blocked" {\n'
                '  name               = "aoai-tok-${var.env}"\n'
                "  disable_local_auth = var.token_enabled\n"
                "}\n"
            ),
        },
    ]

    decls = parse_iac_files(files)
    by_addr = {d["address"]: d for d in decls}

    hcl_svc = by_addr["module.ai_hcl.azurerm_cognitive_account.svc"]
    assert hcl_svc["resolved"] is False
    assert hcl_svc["name"] == ""
    assert hcl_svc["name_pattern"] == "^aoai-(?:dev|prod)-core$"
    assert hcl_svc["security_posture"] == {
        "local_auth_disabled": True,
        "public_network_access_disabled": True,
    }

    # Sensitive bool var (by `sensitive = true` or sensitive name) must stay blocked.
    sens_decl = by_addr["module.ai_hcl.azurerm_cognitive_account.sens_blocked"]
    assert "security_posture" not in sens_decl
    sens_name_decl = by_addr["module.ai_hcl.azurerm_cognitive_account.sens_name_blocked"]
    assert "security_posture" not in sens_name_decl

    json_svc = by_addr["module.ai_json.azurerm_cognitive_account.svc"]
    assert json_svc["name_pattern"] == "^aoai-(?:dev|prod)-core$"
    assert json_svc["security_posture"] == {
        "local_auth_disabled": True,
        "public_network_access_disabled": True,
    }

    json_bare_svc = by_addr["module.ai_json_bare.azurerm_cognitive_account.svc"]
    assert json_bare_svc["name_pattern"] == "^aoai-(?:dev|prod)-core$"
    assert json_bare_svc["security_posture"] == {
        "local_auth_disabled": True,
        "public_network_access_disabled": False,
    }


# ---------------------------------------------------------------------------
# 5. Safe owner/team tags across K8s annotations, Bicep, ARM, CloudFormation
# ---------------------------------------------------------------------------


def test_safe_tags_extraction_and_secret_rejection_across_formats() -> None:
    k8s_yaml = """
apiVersion: serving.kserve.io/v1beta1
kind: InferenceService
metadata:
  name: tagged-llm
  namespace: ai-prod
  labels:
    app.kubernetes.io/team: ai-platform
    env: prod
  annotations:
    truvan.ai/owner: ml-ops@company.com
    service: sk-proj-1234567890abcdefgh
spec: {}
---
apiVersion: serving.kserve.io/v1beta1
kind: InferenceService
metadata:
  name: untagged-llm
spec: {}
"""
    bicep_text = (
        "resource aoai 'Microsoft.CognitiveServices/accounts@2024-10-01' = {\n"
        "  name: 'bicep-tagged'\n"
        "  tags: {\n"
        "    owner: 'ml-owner@company.com'\n"
        "    team: 'genai-team'\n"
        "    'cost-center': 'cc-101'\n"
        "    env: environmentName\n"
        "    service: 'AKIA1234567890ABCDEF'\n"
        "  }\n"
        "  properties: {\n"
        "    disableLocalAuth: true\n"
        "  }\n"
        "}\n"
        "resource aoaiSingle 'Microsoft.CognitiveServices/accounts@2024-10-01' = {\n"
        "  name: 'bicep-single-tags'\n"
        "  tags: { owner: 'single-owner', team: 'single-team' }\n"
        "}\n"
        "resource aoaiClean 'Microsoft.CognitiveServices/accounts@2024-10-01' = {\n"
        "  name: 'bicep-untagged'\n"
        "}\n"
    )
    arm_text = json.dumps(
        {
            "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
            "resources": [
                {
                    "type": "Microsoft.CognitiveServices/accounts",
                    "name": "arm-tagged",
                    "tags": {
                        "owner": "arm-ops@company.com",
                        "team": "[parameters('teamName')]",
                        "env": "staging",
                        "service": "ghp_1234567890abcdefghijklmnop",
                    },
                    "properties": {},
                }
            ],
        }
    )
    cfn_list_yaml = (
        "AWSTemplateFormatVersion: '2010-09-09'\n"
        "Resources:\n"
        "  ListAgent:\n"
        "    Type: AWS::Bedrock::Agent\n"
        "    Properties:\n"
        "      AgentName: cfn-list-agent\n"
        "      Tags:\n"
        "        - Key: owner\n"
        "          Value: bedrock-ops@company.com\n"
        "        - Key: team\n"
        "          Value: !Ref TeamParam\n"
        "        - Key: env\n"
        "          Value: prod\n"
        "        - Key: service\n"
        "          Value: sk-proj-9999999999secretval\n"
    )
    cfn_dict_json = json.dumps(
        {
            "AWSTemplateFormatVersion": "2010-09-09",
            "Resources": {
                "DictAgent": {
                    "Type": "AWS::Bedrock::Agent",
                    "Properties": {
                        "AgentName": "cfn-dict-agent",
                        "Tags": {
                            "owner": "dict-ops@company.com",
                            "team": "agent-core",
                            "cost-center": "cc-99",
                            "service": "AKIA9999999999SECRET",
                        },
                    },
                }
            },
        }
    )

    files = [
        {"path": "k8s/isvc.yaml", "text": k8s_yaml},
        {"path": "azure/tagged.bicep", "text": bicep_text},
        {"path": "azure/tagged.arm.json", "text": arm_text},
        {"path": "aws/list.yaml", "text": cfn_list_yaml},
        {"path": "aws/dict.json", "text": cfn_dict_json},
    ]
    decls = parse_iac_files(files)
    by_name = {d["name"]: d for d in decls}

    k8s = by_name["tagged-llm"]
    assert k8s["owner_hint"] == "ml-ops@company.com"
    assert k8s["team_hint"] == "ai-platform"
    assert k8s["tags"] == {"owner": "ml-ops@company.com", "team": "ai-platform", "env": "prod"}
    assert "sk-proj-" not in json.dumps(k8s)

    assert "tags" not in by_name["untagged-llm"]
    assert "owner_hint" not in by_name["untagged-llm"]

    bicep = by_name["bicep-tagged"]
    assert bicep["owner_hint"] == "ml-owner@company.com"
    assert bicep["team_hint"] == "genai-team"
    assert bicep["tags"] == {"owner": "ml-owner@company.com", "team": "genai-team", "cost_center": "cc-101"}
    assert "AKIA" not in json.dumps(bicep)

    bicep_single = by_name["bicep-single-tags"]
    assert bicep_single["owner_hint"] == "single-owner"
    assert bicep_single["team_hint"] == "single-team"
    assert "tags" not in by_name["bicep-untagged"]

    arm = by_name["arm-tagged"]
    assert arm["owner_hint"] == "arm-ops@company.com"
    assert arm["team_hint"] == ""
    assert arm["tags"] == {"owner": "arm-ops@company.com", "env": "staging"}
    assert "ghp_" not in json.dumps(arm)

    cfn_list = by_name["cfn-list-agent"]
    assert cfn_list["owner_hint"] == "bedrock-ops@company.com"
    assert cfn_list["tags"] == {"owner": "bedrock-ops@company.com", "env": "prod"}
    assert "sk-proj-" not in json.dumps(cfn_list)

    cfn_dict = by_name["cfn-dict-agent"]
    assert cfn_dict["owner_hint"] == "dict-ops@company.com"
    assert cfn_dict["team_hint"] == "agent-core"
    assert cfn_dict["tags"] == {"owner": "dict-ops@company.com", "team": "agent-core", "cost_center": "cc-99"}
    assert "AKIA" not in json.dumps(cfn_dict)


# ---------------------------------------------------------------------------
# 6. Container Apps ingress posture & Cloud Run ingress drift parity
# ---------------------------------------------------------------------------


def test_container_apps_ingress_posture_and_cloud_run_drift_parity() -> None:
    files = [
        {
            "path": "azure/variables.tf",
            "text": 'variable "internal_only" {\n  default = true\n}\n',
        },
        {
            "path": "azure/ca.tf",
            "text": (
                'resource "azurerm_container_app" "ca_internal" {\n'
                '  name = "ca-hcl-internal"\n'
                "  ingress {\n"
                "    external_enabled = !var.internal_only\n"
                "  }\n"
                "}\n"
                'resource "azurerm_container_app" "ca_public" {\n'
                '  name = "ca-hcl-public"\n'
                "  ingress { external_enabled = true }\n"
                "}\n"
                'resource "azurerm_container_app" "ca_omitted" {\n'
                '  name = "ca-hcl-omitted"\n'
                "  ingress {\n"
                "    target_port = 8080\n"
                "  }\n"
                "}\n"
            ),
        },
        {
            "path": "azure/ca.tf.json",
            "text": json.dumps(
                {
                    "resource": {
                        "azurerm_container_app": {
                            "ca_json": {
                                "name": "ca-json-internal",
                                "ingress": [{"external_enabled": False}],
                            }
                        }
                    }
                }
            ),
        },
        {
            "path": "azure/ca.plan.json",
            "text": json.dumps(
                {
                    "planned_values": {
                        "root_module": {
                            "resources": [
                                {
                                    "type": "azurerm_container_app",
                                    "name": "ca_plan",
                                    "address": "azurerm_container_app.ca_plan",
                                    "values": {
                                        "name": "ca-plan-internal",
                                        "ingress": [{"external_enabled": False}],
                                    },
                                }
                            ]
                        }
                    }
                }
            ),
        },
        {
            "path": "azure/ca.bicep",
            "text": (
                "resource caInt 'Microsoft.App/containerApps@2024-03-01' = {\n"
                "  name: 'ca-bicep-internal'\n"
                "  properties: {\n"
                "    configuration: {\n"
                "      ingress: {\n"
                "        external: false\n"
                "      }\n"
                "    }\n"
                "  }\n"
                "}\n"
                "resource caInline 'Microsoft.App/containerApps@2024-03-01' = {\n"
                "  name: 'ca-bicep-public'\n"
                "  properties: {\n"
                "    configuration: {\n"
                "      ingress: { external: true }\n"
                "    }\n"
                "  }\n"
                "}\n"
                "resource caOmit 'Microsoft.App/containerApps@2024-03-01' = {\n"
                "  name: 'ca-bicep-omitted'\n"
                "  properties: {\n"
                "    configuration: {}\n"
                "  }\n"
                "}\n"
            ),
        },
        {
            "path": "azure/ca.arm.json",
            "text": json.dumps(
                {
                    "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
                    "resources": [
                        {
                            "type": "Microsoft.App/containerApps",
                            "name": "ca-arm-internal",
                            "properties": {"configuration": {"ingress": {"external": False}}},
                        },
                        {
                            "type": "Microsoft.App/containerApps",
                            "name": "ca-arm-public",
                            "properties": {"configuration": {"ingress": {"external": True}}},
                        },
                        {
                            "type": "Microsoft.App/containerApps",
                            "name": "ca-arm-omitted",
                            "properties": {"configuration": {"ingress": {}}},
                        },
                    ],
                }
            ),
        },
        {
            "path": "gcp/run.tf",
            "text": (
                'resource "google_cloud_run_v2_service" "cr" {\n'
                '  name    = "chat-run"\n'
                '  ingress = "INGRESS_TRAFFIC_INTERNAL_ONLY"\n'
                "}\n"
            ),
        },
    ]

    decls = parse_compute_iac_files(files)
    by_name = {d["name"]: d for d in decls}

    assert by_name["ca-hcl-internal"]["security_posture"] == {"public_network_access_disabled": True}
    assert by_name["ca-hcl-public"]["security_posture"] == {"public_network_access_disabled": False}
    assert "security_posture" not in by_name["ca-hcl-omitted"]
    assert by_name["ca-json-internal"]["security_posture"] == {"public_network_access_disabled": True}
    assert by_name["ca-plan-internal"]["security_posture"] == {"public_network_access_disabled": True}
    assert by_name["ca-bicep-internal"]["security_posture"] == {"public_network_access_disabled": True}
    assert by_name["ca-bicep-public"]["security_posture"] == {"public_network_access_disabled": False}
    assert "security_posture" not in by_name["ca-bicep-omitted"]
    assert by_name["ca-arm-internal"]["security_posture"] == {"public_network_access_disabled": True}
    assert by_name["ca-arm-public"]["security_posture"] == {"public_network_access_disabled": False}
    assert "security_posture" not in by_name["ca-arm-omitted"]

    # Cloud Run drift evaluation using both dict and object workload forms.
    cr_decl = by_name["chat-run"]
    assert cr_decl["security_posture"] == {"public_network_access_disabled": True}

    cr_dict_all = {
        "name": "chat-run",
        "raw_evidence": {"gcp_resource": {"ingress": "INGRESS_TRAFFIC_ALL"}},
    }
    drifts_all = evaluate_iac_drift(cr_dict_all, cr_decl)
    assert len(drifts_all) == 1
    assert drifts_all[0]["control"] == "public_network_access_disabled"
    assert drifts_all[0]["live"] is False
    assert "chat-run:" in drifts_all[0]["summary"]

    cr_dict_int = {
        "name": "chat-run",
        "raw_evidence": {"gcp_resource": {"ingress": "INGRESS_TRAFFIC_INTERNAL_ONLY"}},
    }
    assert evaluate_iac_drift(cr_dict_int, cr_decl) == []

    cr_obj_ilb = _make_workload(
        name="chat-run",
        cloud="gcp",
        resource_type="run.googleapis.com/Service",
        raw_evidence={"gcp_resource": {"ingress": "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER"}},
    )
    assert evaluate_iac_drift(cr_obj_ilb, cr_decl) == []

    # Dict workload also supports local_auth_enabled check.
    aoai_decl = {
        "file_path": "azure/ai.tf",
        "line": 10,
        "security_posture": {"local_auth_disabled": True},
    }
    aoai_dict = {
        "name": "aoai-dict",
        "local_auth_enabled": True,
        "raw_evidence": {},
    }
    aoai_drifts = evaluate_iac_drift(aoai_dict, aoai_decl)
    assert len(aoai_drifts) == 1
    assert aoai_drifts[0]["control"] == "local_auth_disabled"

    # Negative: omitted Container Apps ingress produces ZERO drift even on live external ingress.
    ca_live_ext = {
        "name": "ca-hcl-omitted",
        "raw_evidence": {"arm_compute": {"ingress_external": True}},
    }
    assert evaluate_iac_drift(ca_live_ext, by_name["ca-hcl-omitted"]) == []


def test_named_tfvars_override_bool_default_and_drop_conflicting_envs() -> None:
    single_env = [
        {
            "path": "infra/variables.tf",
            "text": 'variable "env" {\n  type = string\n}\nvariable "disable_local_auth" {\n  type    = bool\n  default = false\n}\n',
        },
        {
            "path": "infra/prod.tfvars",
            "text": 'env = "prod"\ndisable_local_auth = true\n',
        },
        {
            "path": "infra/main.tf",
            "text": (
                'module "claims_aoai" {\n'
                '  source                        = "./modules/aoai"\n'
                '  name                          = "${var.env}-claims-aoai"\n'
                "  local_auth_enabled            = !var.disable_local_auth\n"
                "  public_network_access_enabled = false\n"
                "}\n"
            ),
        },
        {
            "path": "infra/modules/aoai/main.tf",
            "text": (
                'variable "name" {\n  type = string\n}\n'
                'variable "local_auth_enabled" {\n  type    = bool\n  default = true\n}\n'
                'variable "public_network_access_enabled" {\n  type    = bool\n  default = true\n}\n'
                'resource "azurerm_cognitive_account" "this" {\n'
                "  name                          = var.name\n"
                "  local_auth_enabled            = var.local_auth_enabled\n"
                "  public_network_access_enabled = var.public_network_access_enabled\n"
                "}\n"
            ),
        },
    ]
    decls = parse_iac_files(single_env)
    assert len(decls) == 1
    assert decls[0]["name"] == "prod-claims-aoai"
    assert decls[0]["security_posture"] == {
        "local_auth_disabled": True,
        "public_network_access_disabled": True,
    }

    conflicting_envs = [
        *single_env,
        {"path": "infra/dev.tfvars", "text": 'env = "dev"\ndisable_local_auth = false\n'},
    ]
    conflict_decls = parse_iac_files(conflicting_envs)
    assert len(conflict_decls) == 1
    assert (conflict_decls[0].get("security_posture") or {}).get("local_auth_disabled") is not True
    assert conflict_decls[0]["security_posture"]["public_network_access_disabled"] is True

    direct_conflict = [
        {
            "path": "direct/variables.tf",
            "text": 'variable "disable_local_auth" {\n  type    = bool\n  default = false\n}\n',
        },
        {"path": "direct/dev.tfvars", "text": "disable_local_auth = false\n"},
        {"path": "direct/prod.tfvars", "text": "disable_local_auth = true\n"},
        {
            "path": "direct/main.tf",
            "text": (
                'resource "azurerm_cognitive_account" "direct" {\n'
                '  name               = "direct-aoai"\n'
                "  disable_local_auth = var.disable_local_auth\n"
                "}\n"
            ),
        },
    ]
    direct_decls = parse_iac_files(direct_conflict)
    assert len(direct_decls) == 1
    assert "local_auth_disabled" not in (direct_decls[0].get("security_posture") or {})


def test_cmk_encrypted_drift_checks_gcp_vertex_kms_key_name_and_multicloud_keys() -> None:
    files = [
        {
            "path": "terraform/vertex.tf",
            "text": (
                'resource "google_vertex_ai_endpoint" "rerank" {\n'
                '  display_name = "prod-rerank-vertex"\n'
                "  encryption_spec {\n"
                '    kms_key_name = "projects/p1/locations/us-central1/keyRings/kr/cryptoKeys/k1"\n'
                "  }\n"
                "}\n"
            ),
        }
    ]
    decl = parse_iac_files(files)[0]
    assert decl["security_posture"] == {"cmk_encrypted": True}

    wl_missing_kms = _make_workload(
        name="prod-rerank-vertex",
        cloud="gcp",
        resource_type="aiplatform.googleapis.com/Endpoint",
        raw_evidence={"gcp_resource": {"project_id": "p1", "kms_key_name": ""}},
    )
    drifts = evaluate_iac_drift(wl_missing_kms, decl)
    assert [d["control"] for d in drifts] == ["cmk_encrypted"]

    wl_with_kms = _make_workload(
        name="prod-rerank-vertex",
        cloud="gcp",
        resource_type="aiplatform.googleapis.com/Endpoint",
        raw_evidence={"gcp_resource": {"project_id": "p1", "kms_key_name": "projects/p1/cryptoKeys/k1"}},
    )
    assert evaluate_iac_drift(wl_with_kms, decl) == []

    wl_omitted = _make_workload(
        name="prod-rerank-vertex",
        cloud="gcp",
        resource_type="aiplatform.googleapis.com/Endpoint",
        raw_evidence={"gcp_resource": {"project_id": "p1"}},
    )
    assert evaluate_iac_drift(wl_omitted, decl) == []
