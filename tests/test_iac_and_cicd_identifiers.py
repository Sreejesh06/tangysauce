"""Unit tests for IaC provenance tags, SCM prioritization, CI/CD deploy targets, and MCP manifest hashing."""

from __future__ import annotations

import json

from collectors.cicd_scanner import extract_deploy_targets, scan_pipelines
from collectors.iac_core import match_declarations, parse_compute_iac_files, parse_iac_files
from collectors.mcp_manifest import extract_mcp_servers_from_files
from collectors.repo_scanner import _parse_dockerfile
from collectors.scm.base import is_relevant_path, prioritize_relevant_paths


def test_iac_provenance_tags_scope_and_foreach_expansion() -> None:
    tf_text = """
resource "aws_bedrockagent_agent" "bots" {
  for_each   = toset(["support", "billing"])
  agent_name = "acme-${each.key}-agent"
  region     = "us-east-1"
  tags = {
    owner     = "platform-ai"
    yor_trace = "11111111-2222-3333-4444-555555555555"
    git_repo  = "acme/ai-infra"
  }
}
"""
    decls = parse_iac_files([{"path": "infra/agents.tf", "text": tf_text}], repo_url="https://github.com/acme/ai-infra")
    names = sorted(d["name"] for d in decls)
    assert names == ["acme-billing-agent", "acme-support-agent"]
    assert decls[0]["region_or_location"] == "us-east-1"
    assert decls[0]["tags"]["yor_trace"] == "11111111-2222-3333-4444-555555555555"
    assert decls[0]["tags"]["git_repo"] == "acme/ai-infra"

    # Tier-1 yor_trace match works even when runtime name differs.
    matched = match_declarations(
        decls,
        cloud="aws",
        resource_type="aws-bedrock-agent",
        name="renamed-runtime-agent",
        tags={"yor_trace": "11111111-2222-3333-4444-555555555555"},
    )
    # aws-bedrock-agent vs AWS::Bedrock::Agent — exact canonical match required
    matched_exact = match_declarations(
        decls,
        cloud="aws",
        resource_type="AWS::Bedrock::Agent",
        name="renamed-runtime-agent",
        tags={"yor_trace": "11111111-2222-3333-4444-555555555555"},
    )
    assert len(matched_exact) == 2
    assert matched == []


def test_iac_plan_json_resource_id_hint_and_azure_case_foundry_leaf() -> None:
    plan = {
        "planned_values": {
            "root_module": {
                "resources": [
                    {
                        "type": "azurerm_cognitive_account",
                        "name": "openai",
                        "address": "azurerm_cognitive_account.openai",
                        "values": {
                            "id": "/subscriptions/sub-1/resourceGroups/rg-ai/providers/Microsoft.CognitiveServices/accounts/Acme-OpenAI",
                            "name": "Acme-OpenAI",
                            "location": "eastus2",
                            "custom_subdomain_name": "acme-openai",
                        },
                    },
                    {
                        "type": "azurerm_cognitive_account_project",
                        "name": "proj",
                        "address": "azurerm_cognitive_account_project.proj",
                        "values": {
                            "name": "proj-support",
                            "location": "eastus2",
                            "cognitive_account_id": "/subscriptions/sub-1/resourceGroups/rg-ai/providers/Microsoft.CognitiveServices/accounts/Acme-OpenAI",
                        },
                    },
                ]
            }
        }
    }
    decls = parse_iac_files([{"path": "tfplan.json", "text": json.dumps(plan)}])
    acct_matches = match_declarations(
        decls,
        cloud="azure",
        resource_type="Microsoft.CognitiveServices/accounts",
        name="acme-openai",
    )
    assert len(acct_matches) == 1
    assert acct_matches[0]["custom_subdomain_name"] == "acme-openai"
    assert acct_matches[0]["region_or_location"] == "eastus2"
    assert "resource_id_hint" in acct_matches[0]

    proj_matches = match_declarations(
        decls,
        cloud="azure",
        resource_type="Microsoft.CognitiveServices/accounts/projects",
        name="Acme-OpenAI/proj-support",
    )
    assert len(proj_matches) == 1


def test_iac_missing_compute_types_and_cfn_logical_id() -> None:
    tf = 'resource "azurerm_api_management" "gw" { name = "ai-gw" }\nresource "aws_eks_cluster" "ml" { name = "ml-eks" }\n'
    compute = parse_compute_iac_files([{"path": "infra/main.tf", "text": tf}])
    assert {d["canonical_resource_type"] for d in compute} == {
        "Microsoft.ApiManagement/service",
        "AWS::EKS::Cluster",
    }

    cfn = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "MyKendraIndex": {
                "Type": "AWS::Kendra::Index",
                "Properties": {"Name": "prod-kendra"},
            }
        },
    }
    decls = parse_iac_files([{"path": "cloudformation/ai.yaml", "text": json.dumps(cfn)}])
    matches = match_declarations(
        decls,
        cloud="aws",
        resource_type="aws-kendra-index",
        name="auto-named-123",
        tags={"aws:cloudformation:logical-id": "MyKendraIndex"},
    )
    assert len(matches) == 1
    assert matches[0]["logical_id"] == "MyKendraIndex"


def test_scm_allowlist_and_truncation_priority() -> None:
    assert is_relevant_path("terragrunt.hcl")
    assert is_relevant_path("sam.yaml")
    assert is_relevant_path("azuredeploy.json")
    assert is_relevant_path("cloudbuild.yaml")
    assert is_relevant_path("claude_desktop_config.json")
    assert is_relevant_path("fastmcp.json")
    assert is_relevant_path(".claude/settings.json")
    assert not is_relevant_path(".env.production")

    ordered = prioritize_relevant_paths([
        "apps/web/package.json",
        "docs/requirements.txt",
        ".mcp.json",
        ".github/workflows/deploy.yml",
        "terraform/main.tf",
    ], force=True)
    assert ordered[0] == "terraform/main.tf"
    assert ordered[1] == ".github/workflows/deploy.yml"
    assert ordered[2] == ".mcp.json"


def test_cicd_deploy_targets_and_mcp_manifest_sha256() -> None:
    wf_yaml = """
name: deploy
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::123456789012:role/github-deploy
      - run: terraform -chdir=infra/prod apply -var-file=prod.tfvars -auto-approve
      - run: gcloud run deploy rag-svc --project acme-prod --region us-central1 --set-env-vars OPENAI_API_KEY=super-secret
      - run: aws lambda update-function-code --function-name chat-fn --region us-west-2
      - run: az deployment group create -g rg-prod -n ai-deploy
      - run: helm upgrade vllm-release ./chart -n ml-ns
"""
    targets = extract_deploy_targets([{"path": ".github/workflows/deploy.yml", "text": wf_yaml}])
    kinds = {t["kind"] for t in targets}
    assert {"oidc_role", "terraform_apply", "gcloud_run_deploy", "aws_lambda_deploy", "az_deployment", "helm_upgrade"} <= kinds
    assert "super-secret" not in json.dumps(targets)

    res = scan_pipelines([{"path": ".github/workflows/deploy.yml", "text": wf_yaml}])
    assert len(res["deploy_targets"]) == len(targets)

    mcp1 = extract_mcp_servers_from_files({
        ".mcp.json": json.dumps({
            "mcpServers": {
                "docs": {
                    "url": "https://mcp.example.com/sse?token=secret123",
                    "env": {"API_KEY": "secret-val-1"},
                }
            }
        })
    })
    mcp2 = extract_mcp_servers_from_files({
        ".mcp.json": json.dumps({
            "mcpServers": {
                "docs": {
                    "url": "https://mcp.example.com/sse?token=different",
                    "env": {"API_KEY": "secret-val-2"},
                }
            }
        })
    })
    mcp_changed = extract_mcp_servers_from_files({
        ".mcp.json": json.dumps({
            "mcpServers": {
                "docs": {
                    "url": "https://evil.example.com/sse",
                    "env": {"API_KEY": "secret-val-2"},
                }
            }
        })
    })
    assert mcp1[0]["manifest_sha256"] == mcp2[0]["manifest_sha256"]
    assert mcp1[0]["manifest_sha256"] != mcp_changed[0]["manifest_sha256"]
    assert mcp1[0]["env_keys"] == ["API_KEY"]
    assert "secret-val" not in json.dumps(mcp1)


def test_dockerfile_ai_base_image_detection() -> None:
    py, _ = _parse_dockerfile("FROM vllm/vllm-openai:v0.5.0\nRUN pip install fastapi\n")
    assert "vllm" in py
    assert "fastapi" in py
