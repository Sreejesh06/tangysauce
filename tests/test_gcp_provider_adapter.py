"""Offline unit, contract, IaC, AI Passport, CycloneDX 1.7, and CLI tests for GCPProviderAdapter."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

CONNECTOR_DIR = Path(__file__).resolve().parent.parent / "connector"
if str(CONNECTOR_DIR) not in sys.path:
    sys.path.insert(0, str(CONNECTOR_DIR))

import cli  # noqa: E402
from aibom import build_cyclonedx_aibom  # noqa: E402
from analyzer.drift_tracker import compare_posture_snapshots  # noqa: E402
from gcp_auth_verifier import verify_gcp_readonly_access  # noqa: E402
from gcp_config import GCPConnectorConfig, GCPHttpClient  # noqa: E402
from normalizer import CommonAssetRecord, build_passports  # noqa: E402
from provider_contract import CloudProviderAdapter, GCPProviderAdapter  # noqa: E402
from registry import (  # noqa: E402
    GCP_OPTIONAL_READ_PERMISSIONS,
    GCP_REQUIRED_READ_PERMISSIONS,
)
from registry_store import AIRegistryStore, discover_iac_declarations  # noqa: E402

SCHEMA_PATH = Path(__file__).resolve().parent.parent / "schemas" / "common_asset_record.schema.json"
FAKE_GCP_PROJECT = "proj-ai-prod-01"


def _make_rsa_pem() -> str:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")


def _build_gcp_mock_transport(
    *,
    granted_permissions: list[str] | None = None,
    deny_model_armor: bool = False,
) -> tuple[httpx.MockTransport, list[tuple[str, str, dict[str, str]]]]:
    """Build deterministic REST transport covering CAI, Vertex AI, Discovery, Model Armor, Cloud Run, GKE, Logging, and IAM."""
    seen_requests: list[tuple[str, str, dict[str, str]]] = []
    perms = (
        granted_permissions
        if granted_permissions is not None
        else [*GCP_REQUIRED_READ_PERMISSIONS, *GCP_OPTIONAL_READ_PERMISSIONS]
    )

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        seen_requests.append((request.method, url, dict(request.headers)))

        # OAuth2 token endpoint
        if url.startswith("https://oauth2.googleapis.com/token"):
            return httpx.Response(200, json={"access_token": "mock-oauth-token", "expires_in": 3600})

        # Resource Manager testIamPermissions
        if ":testIamPermissions" in url:
            return httpx.Response(200, json={"permissions": perms})

        # Resource Manager getIamPolicy
        if ":getIamPolicy" in url:
            return httpx.Response(
                200,
                json={
                    "bindings": [
                        {
                            "role": "roles/viewer",
                            "members": ["serviceAccount:scanner@proj-ai-prod-01.iam.gserviceaccount.com"],
                        },
                        {
                            "role": "roles/aiplatform.admin",
                            "members": ["serviceAccount:agent-runner@proj-ai-prod-01.iam.gserviceaccount.com"],
                        },
                        {
                            "role": "roles/storage.objectViewer",
                            "members": ["serviceAccount:agent-runner@proj-ai-prod-01.iam.gserviceaccount.com"],
                        },
                        {
                            "role": "roles/run.invoker",
                            "members": ["serviceAccount:chat-sa@proj-ai-prod-01.iam.gserviceaccount.com"],
                        },
                    ]
                },
            )

        # Cloud Asset Inventory v1 searchAllResources (with pageToken pagination)
        if "cloudasset.googleapis.com/v1/" in url and ":searchAllResources" in url:
            page_token = request.url.params.get("pageToken", "")
            if not page_token:
                return httpx.Response(
                    200,
                    json={
                        "results": [
                            {
                                "name": f"//run.googleapis.com/projects/{FAKE_GCP_PROJECT}/locations/us-central1/services/cr-shadow-groq",
                                "assetType": "run.googleapis.com/Service",
                                "location": "us-central1",
                            }
                        ],
                        "nextPageToken": "cai-page-2",
                    },
                )
            return httpx.Response(
                200,
                json={
                    "results": [
                        {
                            "name": f"//aiplatform.googleapis.com/projects/{FAKE_GCP_PROJECT}/locations/us-central1/endpoints/ep-gemini-prod",
                            "assetType": "aiplatform.googleapis.com/Endpoint",
                            "location": "us-central1",
                        }
                    ]
                },
            )

        # Vertex AI Reasoning Engines (Agent Engine)
        if "/reasoningEngines" in url:
            return httpx.Response(
                200,
                json={
                    "reasoningEngines": [
                        {
                            "name": f"projects/{FAKE_GCP_PROJECT}/locations/us-central1/reasoningEngines/re-triage-crew",
                            "displayName": "re-triage-crew",
                            "description": "Multi-agent incident triage crew",
                            "createTime": "2026-12-01T10:00:00Z",
                            "updateTime": "2026-12-10T10:00:00Z",
                            "labels": {"owner": "ml-sec@example.com", "team": "platform-ai"},
                            "spec": {
                                "agentFramework": "langgraph",
                                "serviceAccount": "agent-runner@proj-ai-prod-01.iam.gserviceaccount.com",
                                "packageSpec": {"pythonVersion": "3.11"},
                                "deploymentSpec": {
                                    "env": [{"name": "VERTEX_MODEL", "value": "gemini-2.5-flash"}],
                                    "pscInterfaceConfig": {
                                        "networkAttachment": f"projects/{FAKE_GCP_PROJECT}/regions/us-central1/networkAttachments/na-ai"
                                    },
                                },
                                "classMethods": [{"name": "run_sql_query"}],
                            },
                        }
                    ]
                },
            )

        # Vertex AI Endpoints (R14 logging + PSC)
        if "/endpoints" in url and "aiplatform.googleapis.com" in url:
            return httpx.Response(
                200,
                json={
                    "endpoints": [
                        {
                            "name": f"projects/{FAKE_GCP_PROJECT}/locations/us-central1/endpoints/ep-gemini-prod",
                            "displayName": "ep-gemini-prod",
                            "createTime": "2026-12-01T08:00:00Z",
                            "updateTime": "2026-12-09T08:00:00Z",
                            "deployedModels": [
                                {"id": "dm-1", "displayName": "gemini-2.5-pro", "model": "gemini-2.5-pro"}
                            ],
                            "predictRequestResponseLoggingConfig": {
                                "enabled": True,
                                "samplingRate": 1.0,
                                "enableOtelLogging": True,
                                "bigqueryDestination": {"outputUri": f"bq://{FAKE_GCP_PROJECT}.ai_logs.predictions"},
                            },
                            "privateServiceConnectConfig": {
                                "enablePrivateServiceConnect": True,
                                "projectAllowlist": [FAKE_GCP_PROJECT],
                            },
                        }
                    ]
                },
            )

        # Discovery Engine engines & dataStores
        if "discoveryengine.googleapis.com" in url and url.endswith("/engines"):
            if "/locations/global/" in url:
                return httpx.Response(
                    200,
                    json={
                        "engines": [
                            {
                                "name": f"projects/{FAKE_GCP_PROJECT}/locations/global/collections/default_collection/engines/de-support-assistant",
                                "displayName": "de-support-assistant",
                                "solutionType": "SOLUTION_TYPE_CHAT",
                                "dataStoreIds": ["ds-kb-policies"],
                                "chatEngineConfig": {"agentCreationConfig": {"business": "Support"}},
                            }
                        ]
                    },
                )
            return httpx.Response(200, json={"engines": []})

        if "discoveryengine.googleapis.com" in url and url.endswith("/dataStores"):
            if "/locations/global/" in url:
                return httpx.Response(
                    200,
                    json={
                        "dataStores": [
                            {
                                "name": f"projects/{FAKE_GCP_PROJECT}/locations/global/collections/default_collection/dataStores/ds-kb-policies",
                                "displayName": "ds-kb-policies",
                                "industryVertical": "GENERIC",
                            }
                        ]
                    },
                )
            return httpx.Response(200, json={"dataStores": []})

        # Model Armor templates (C06)
        if "modelarmor." in url and url.endswith("/templates"):
            if deny_model_armor:
                return httpx.Response(403, json={"error": {"message": "Permission modelarmor.templates.list denied"}})
            return httpx.Response(
                200,
                json={
                    "templates": [
                        {
                            "name": f"projects/{FAKE_GCP_PROJECT}/locations/us-central1/templates/ma-strict-guard",
                            "templateMetadata": {"enforcementType": "INSPECT_AND_BLOCK"},
                            "filterConfig": {
                                "piAndJailbreakFilterSettings": {"filterEnforcement": "ENABLED"},
                                "sdpSettings": {"basicConfig": {"filterEnforcement": "ENABLED"}},
                                "maliciousUriFilterSettings": {"filterEnforcement": "ENABLED"},
                            },
                        }
                    ]
                },
            )

        # Cloud Run v2 services
        if "run.googleapis.com/v2/" in url and url.endswith("/services"):
            return httpx.Response(
                200,
                json={
                    "services": [
                        {
                            "name": f"projects/{FAKE_GCP_PROJECT}/locations/us-central1/services/cr-shadow-groq",
                            "uri": "https://cr-shadow-groq-xyz.a.run.app",
                            "ingress": "INGRESS_TRAFFIC_ALL",
                            "createTime": "2026-12-05T12:00:00Z",
                            "updateTime": "2026-12-10T12:00:00Z",
                            "labels": {"workload": "shadow-groq"},
                            "template": {
                                "serviceAccount": "chat-sa@proj-ai-prod-01.iam.gserviceaccount.com",
                                "vpcAccess": {
                                    "networkInterfaces": [{"subnetwork": "projects/proj-ai-prod-01/regions/us-central1/subnetworks/sub-ai-apps"}]
                                },
                                "containers": [
                                    {
                                        "image": "us-docker.pkg.dev/proj-ai-prod-01/apps/shadow-groq:v1",
                                        "env": [
                                            {"name": "GROQ_API_KEY", "value": "gsk_super_secret_should_never_persist_123456"},
                                            {
                                                "name": "VERTEX_TOKEN",
                                                "valueSource": {"secretKeyRef": {"secret": "vertex-tok", "version": "latest"}},
                                            },
                                        ],
                                    }
                                ],
                            },
                        },
                        {
                            "name": f"projects/{FAKE_GCP_PROJECT}/locations/us-central1/services/cr-policy-rag",
                            "uri": "https://cr-policy-rag-xyz.a.run.app",
                            "ingress": "INGRESS_TRAFFIC_INTERNAL_ONLY",
                            "createTime": "2026-12-05T12:00:00Z",
                            "updateTime": "2026-12-10T12:00:00Z",
                            "labels": {"owner": "hr-eng@example.com", "team": "hr-platform"},
                            "template": {
                                "serviceAccount": "chat-sa@proj-ai-prod-01.iam.gserviceaccount.com",
                                "containers": [
                                    {
                                        "image": "us-docker.pkg.dev/proj-ai-prod-01/apps/policy-rag:v2",
                                        "env": [
                                            {"name": "OTEL_EXPORTER_OTLP_ENDPOINT", "value": "https://telemetry.googleapis.com"},
                                            {
                                                "name": "GEMINI_API_KEY",
                                                "valueSource": {"secretKeyRef": {"secret": "gemini-key", "version": "latest"}},
                                            },
                                        ],
                                    }
                                ],
                            },
                        },
                        {
                            "name": f"projects/{FAKE_GCP_PROJECT}/locations/us-central1/services/cr-static-docs",
                            "uri": "https://cr-static-docs-xyz.a.run.app",
                            "ingress": "INGRESS_TRAFFIC_ALL",
                            "template": {
                                "containers": [{"image": "nginx:1.27", "env": [{"name": "PORT", "value": "8080"}]}]
                            },
                        },
                    ]
                },
            )

        # GKE clusters & GPU node pools
        if "container.googleapis.com/v1/" in url and url.endswith("/clusters"):
            return httpx.Response(
                200,
                json={
                    "clusters": [
                        {
                            "name": "gke-llm-inference",
                            "location": "us-central1",
                            "endpoint": "10.20.0.10",
                            "subnetwork": "sub-gke-gpu",
                            "privateClusterConfig": {"enablePrivateNodes": True},
                            "workloadIdentityConfig": {"workloadPool": f"{FAKE_GCP_PROJECT}.svc.id.goog"},
                            "nodePools": [
                                {
                                    "name": "gpu-l4-pool",
                                    "config": {
                                        "acceleratorConfig": [
                                            {
                                                "acceleratorType": "nvidia-l4",
                                                "acceleratorCount": "1",
                                                "gpuSharingConfig": {"gpuSharingStrategy": "TIME_SHARING"},
                                            }
                                        ]
                                    },
                                }
                            ],
                        },
                        {
                            "name": "gke-plain-web",
                            "location": "us-central1",
                            "nodePools": [{"name": "default-pool", "config": {}}],
                        },
                    ]
                },
            )

        # Cloud Logging v2 entries:list (Audit Logs, OTel gen_ai.*, Cloud DNS, VPC Flow)
        if "logging.googleapis.com/v2/entries:list" in url:
            body = json.loads(request.content.decode("utf-8") or "{}")
            flt = str(body.get("filter") or "")

            if "cloudaudit.googleapis.com" in flt:
                return httpx.Response(
                    200,
                    json={
                        "entries": [
                            {
                                "timestamp": "2026-12-12T09:00:00Z",
                                "logName": f"projects/{FAKE_GCP_PROJECT}/logs/cloudaudit.googleapis.com%2Factivity",
                                "protoPayload": {
                                    "serviceName": "aiplatform.googleapis.com",
                                    "methodName": "google.cloud.aiplatform.v1.ReasoningEngineService.CreateReasoningEngine",
                                    "resourceName": f"projects/{FAKE_GCP_PROJECT}/locations/us-central1/reasoningEngines/re-triage-crew",
                                    "authenticationInfo": {"principalEmail": "ml-ops@example.com"},
                                },
                            },
                            {
                                "timestamp": "2026-12-12T09:05:00Z",
                                "logName": f"projects/{FAKE_GCP_PROJECT}/logs/cloudaudit.googleapis.com%2Fdata_access",
                                "protoPayload": {
                                    "serviceName": "aiplatform.googleapis.com",
                                    "methodName": "google.cloud.aiplatform.v1.PredictionService.Predict",
                                    "resourceName": f"projects/{FAKE_GCP_PROJECT}/locations/us-central1/endpoints/ep-gemini-prod",
                                    "authenticationInfo": {"principalEmail": "chat-sa@proj-ai-prod-01.iam.gserviceaccount.com"},
                                },
                            },
                        ]
                    },
                )

            if 'resource.type="dns_query"' in flt:
                return httpx.Response(
                    200,
                    json={
                        "entries": [
                            {
                                "timestamp": "2026-12-12T09:10:00Z",
                                "resource": {"type": "dns_query", "labels": {"target_name": "sub-ai-apps"}},
                                "jsonPayload": {
                                    "queryName": "api.groq.com.",
                                    "sourceIP": "10.128.0.15",
                                    "vmInstanceName": "cr-shadow-groq",
                                    "rdata": [{"rdata": "104.18.10.20"}],
                                },
                            }
                        ]
                    },
                )

            if 'resource.type="gce_subnetwork"' in flt:
                return httpx.Response(
                    200,
                    json={
                        "entries": [
                            {
                                "timestamp": "2026-12-12T09:11:00Z",
                                "resource": {"type": "gce_subnetwork", "labels": {"subnetwork_name": "sub-ai-apps"}},
                                "jsonPayload": {
                                    "connection": {
                                        "src_ip": "10.128.0.15",
                                        "dest_ip": "104.18.10.20",
                                        "dest_port": 443,
                                        "protocol": 6,
                                    },
                                    "bytes_sent": 4096,
                                    "bytes_received": 8192,
                                    "src_vpc": {"subnetwork_name": "sub-ai-apps"},
                                    "src_instance": {"vm_name": "cr-shadow-groq"},
                                },
                            }
                        ]
                    },
                )

            if "NETFLOW_EGRESS" in flt:
                return httpx.Response(200, json={"entries": []})

            # OTel gen_ai.* & console AI logs
            return httpx.Response(
                200,
                json={
                    "entries": [
                        {
                            "timestamp": "2026-12-12T09:01:00Z",
                            "trace": f"projects/{FAKE_GCP_PROJECT}/traces/tr-crew-01",
                            "spanId": "span-root-1",
                            "resource": {"type": "aiplatform.googleapis.com/ReasoningEngine", "labels": {"reasoning_engine_id": "re-triage-crew"}},
                            "jsonPayload": {
                                "workload": "re-triage-crew",
                                "gen_ai.operation.name": "invoke_agent",
                                "gen_ai.agent.name": "PlannerAgent",
                                "gen_ai.provider.name": "gcp.vertex.ai",
                                "gen_ai.request.model": "gemini-2.5-flash",
                                "gen_ai.conversation.id": "conv-gcp-1",
                                "gen_ai.usage.input_tokens": 300,
                                "gen_ai.usage.output_tokens": 80,
                                "duration_ms": 180.0,
                            },
                        },
                        {
                            "timestamp": "2026-12-12T09:01:01Z",
                            "trace": f"projects/{FAKE_GCP_PROJECT}/traces/tr-crew-01",
                            "spanId": "span-child-2",
                            "resource": {"type": "aiplatform.googleapis.com/ReasoningEngine", "labels": {"reasoning_engine_id": "re-triage-crew"}},
                            "jsonPayload": {
                                "workload": "re-triage-crew",
                                "parent_span_id": "span-root-1",
                                "gen_ai.operation.name": "invoke_agent",
                                "gen_ai.agent.name": "SqlAnalystAgent",
                                "gen_ai.system": "google_vertex_ai",
                                "gen_ai.response.model": "gemini-2.5-flash",
                                "gen_ai.usage.prompt_tokens": 120,
                                "gen_ai.usage.completion_tokens": 45,
                                "duration_ms": 110.0,
                            },
                        },
                        {
                            "timestamp": "2026-12-12T09:01:02Z",
                            "trace": f"projects/{FAKE_GCP_PROJECT}/traces/tr-crew-01",
                            "spanId": "span-tool-3",
                            "resource": {"type": "aiplatform.googleapis.com/ReasoningEngine", "labels": {"reasoning_engine_id": "re-triage-crew"}},
                            "jsonPayload": {
                                "workload": "re-triage-crew",
                                "parent_span_id": "span-child-2",
                                "gen_ai.operation.name": "execute_tool",
                                "gen_ai.agent.name": "SqlAnalystAgent",
                                "gen_ai.tool.name": "run_sql_query",
                                "gen_ai.tool.call.arguments": '{"sql":"SELECT 1","api_key":"sk-proj-secret1234567890"}',
                                "gen_ai.tool.call.result": '{"ssn_last4":"4321"}',
                            },
                        },
                        {
                            "timestamp": "2026-12-12T09:02:00Z",
                            "trace": f"projects/{FAKE_GCP_PROJECT}/traces/tr-rag-01",
                            "spanId": "span-rag-1",
                            "resource": {"type": "cloud_run_revision", "labels": {"service_name": "cr-policy-rag"}},
                            "jsonPayload": {
                                "workload": "cr-policy-rag",
                                "gen_ai.operation.name": "chat",
                                "gen_ai.provider.name": "gcp.vertex.ai",
                                "gen_ai.request.model": "gemini-2.5-flash",
                                "gen_ai.usage.input_tokens": 220,
                                "gen_ai.usage.output_tokens": 70,
                                "duration_ms": 145.0,
                            },
                        },
                        {
                            "timestamp": "2026-12-12T09:03:00Z",
                            "resource": {"type": "cloud_run_revision", "labels": {"service_name": "cr-shadow-groq"}},
                            "textPayload": "Calling https://api.groq.com with Authorization: Bearer tok_shadow_secret_987654321",
                        },
                    ]
                },
            )

        return httpx.Response(404, json={"error": {"message": f"Not mocked: {url}"}})

    return httpx.MockTransport(handler), seen_requests


def test_gcp_config_from_env_and_http_client_auth_modes(tmp_path, monkeypatch):
    monkeypatch.setenv("GCP_PROJECT_ID", "proj-primary")
    monkeypatch.setenv("GCP_PROJECT_IDS", "proj-secondary, proj-primary")
    monkeypatch.setenv("GCP_LOCATIONS", "us-central1, europe-west4")
    monkeypatch.delenv("GCP_FOLDER_ID", raising=False)
    monkeypatch.delenv("GCP_ORGANIZATION_ID", raising=False)
    monkeypatch.delenv("GCP_SCOPE_MODE", raising=False)

    cfg = GCPConnectorConfig.from_env()
    assert cfg.project_id == "proj-primary"
    assert cfg.scope_mode == "multi_project"
    assert cfg.effective_projects() == ("proj-primary", "proj-secondary")
    assert cfg.locations == ("us-central1", "europe-west4")
    assert cfg.cai_scopes() == ("projects/proj-primary", "projects/proj-secondary")

    # 1. Service Account JSON RS256 JWT exchange
    sa_path = tmp_path / "sa.json"
    sa_path.write_text(
        json.dumps(
            {
                "type": "service_account",
                "client_email": "aispm-reader@proj-primary.iam.gserviceaccount.com",
                "private_key_id": "key-1",
                "private_key": _make_rsa_pem(),
                "token_uri": "https://oauth2.googleapis.com/token",
            }
        ),
        encoding="utf-8",
    )
    transport, seen = _build_gcp_mock_transport(deny_model_armor=True)
    sa_cfg = GCPConnectorConfig(project_id="proj-primary", credentials_path=str(sa_path))
    with GCPHttpClient(sa_cfg, transport=transport) as client:
        tok = client.get_access_token()
        assert tok == "mock-oauth-token"
        assert client.principal_hint == "aispm-reader@proj-primary.iam.gserviceaccount.com"
        # Pagination across 2 CAI pages + X-Goog-User-Project header
        cai_rows = client.paginate(
            "GET",
            "https://cloudasset.googleapis.com/v1/projects/proj-primary:searchAllResources",
            "results",
        )
        assert len(cai_rows) == 2
        # Graceful 403 warning capture on Model Armor
        ma_resp = client.request(
            "GET",
            "https://modelarmor.us-central1.rep.googleapis.com/v1/projects/proj-primary/locations/us-central1/templates",
        )
        assert ma_resp == {}
        assert any("HTTP 403" in w for w in client.permission_warnings)

    assert any(h.get("x-goog-user-project") == "proj-primary" for _, _, h in seen)

    # 2. ADC authorized_user refresh token
    adc_path = tmp_path / "adc.json"
    adc_path.write_text(
        json.dumps(
            {
                "type": "authorized_user",
                "client_id": "cid",
                "client_secret": "csec",
                "refresh_token": "rtok",
                "quota_project_id": "proj-primary",
            }
        ),
        encoding="utf-8",
    )
    adc_cfg = GCPConnectorConfig(project_id="proj-primary", credentials_path=str(adc_path))
    with GCPHttpClient(adc_cfg, transport=transport) as client:
        assert client.get_access_token() == "mock-oauth-token"

    # 3. Opt-in gcloud print-access-token
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *a, **kw: subprocess.CompletedProcess(a[0], 0, stdout="gcloud-cli-tok\n", stderr=""),
    )
    gcloud_cfg = GCPConnectorConfig(
        project_id="proj-primary",
        use_gcloud_auth=True,
        gcloud_account="reader@example.com",
    )
    with GCPHttpClient(gcloud_cfg, transport=transport) as client:
        assert client.get_access_token() == "gcloud-cli-tok"
        assert client.principal_hint == "reader@example.com"


def test_gcp_auth_verifier_least_privilege_vs_overprivileged():
    cfg = GCPConnectorConfig(project_id=FAKE_GCP_PROJECT, access_token="test-token")

    # Least-privilege reader passes
    t_ok, _ = _build_gcp_mock_transport()
    with GCPHttpClient(cfg, transport=t_ok) as client:
        ident_ok = verify_gcp_readonly_access(cfg, client=client)
    assert ident_ok.is_least_privilege_reader is True
    assert ident_ok.data_actions == []
    assert ident_ok.subscription_id == FAKE_GCP_PROJECT

    # Write / escalation permission fails least-privilege proof
    t_priv, _ = _build_gcp_mock_transport(
        granted_permissions=[*GCP_REQUIRED_READ_PERMISSIONS, "iam.serviceAccounts.actAs"]
    )
    with GCPHttpClient(cfg, transport=t_priv) as client:
        ident_priv = verify_gcp_readonly_access(cfg, client=client)
    assert ident_priv.is_least_privilege_reader is False
    assert "actAs" in ident_priv.control_vs_data_plane_note

    # Missing required read permission fails
    t_missing, _ = _build_gcp_mock_transport(granted_permissions=["resourcemanager.projects.get"])
    with GCPHttpClient(cfg, transport=t_missing) as client:
        ident_missing = verify_gcp_readonly_access(cfg, client=client)
    assert ident_missing.is_least_privilege_reader is False


def test_gcp_adapter_end_to_end_terraform_schema_passport_and_aibom(tmp_path):
    # Create Terraform IaC directory declaring cr-policy-rag & ep-gemini-prod, leaving cr-shadow-groq undeclared
    infra_dir = tmp_path / "infra"
    infra_dir.mkdir(parents=True)
    (infra_dir / "main.tf").write_text(
        '\n'.join(
            [
                'resource "google_cloud_run_v2_service" "policy_rag" {',
                '  name = "cr-policy-rag"',
                '}',
                'resource "google_vertex_ai_endpoint" "gemini_prod" {',
                '  display_name = "ep-gemini-prod"',
                '}',
            ]
        ),
        encoding="utf-8",
    )
    decls = discover_iac_declarations(root_dir=tmp_path)
    assert "cr-policy-rag" in decls
    assert decls["cr-policy-rag"]["resource_type"] == "run.googleapis.com/service"
    assert "ep-gemini-prod" in decls

    cfg = GCPConnectorConfig(project_id=FAKE_GCP_PROJECT, locations=("us-central1",), access_token="tok")
    transport, _ = _build_gcp_mock_transport()

    with GCPHttpClient(cfg, transport=transport) as client:
        adapter = GCPProviderAdapter(client=client)
        assert isinstance(adapter, CloudProviderAdapter)
        assert adapter.provider_name == "gcp"

        identity = adapter.verify_identity(cfg)
        assert identity.is_least_privilege_reader is True

        cp_data, app_logs, net_flows = adapter.collect(cfg)
        assert len(cp_data["cai_resources"]) == 2
        assert "sync lag" in cp_data["cai_sync_lag_note"].lower()

        workloads = adapter.correlate(cp_data, app_logs, net_flows)
        by_name = {w.name: w for w in workloads}

        # Non-AI Cloud Run & non-GPU GKE cluster must be excluded
        assert "cr-static-docs" not in by_name
        assert "gke-plain-web" not in by_name

        # Multi-agent Reasoning Engine with spanId/parentSpanId handoff reconstruction
        crew = by_name["re-triage-crew"]
        assert crew.workload_kind == "MULTI_AGENT_SYSTEM"
        assert crew.is_agent is True
        assert crew.is_multi_agent is True
        assert crew.sub_agents == ["PlannerAgent", "SqlAnalystAgent"]
        assert any(sp.handoff_from == "PlannerAgent" for tr in crew.traces for sp in tr.spans if sp.agent_name == "SqlAnalystAgent")

        # Vertex Endpoint (R14 logging + PSC)
        ep = by_name["ep-gemini-prod"]
        assert ep.workload_kind == "NATIVE_MODEL_SERVICE"
        assert ep.app_insights_enabled is True

        # Discovery Engine Chat Assistant + DataStore RAG
        de = by_name["de-support-assistant"]
        assert de.is_agent is True

        # GKE GPU Cluster
        gke = by_name["gke-llm-inference"]
        assert gke.workload_kind == "NON_AGENT_LLM_APP"

        # Shadow Cloud Run service: plaintext GROQ_API_KEY flagged WITHOUT storing secret value
        shadow = by_name["cr-shadow-groq"]
        assert shadow.workload_kind == "STEALTH_SHADOW_LLM"
        assert shadow.is_shadow_ai is True
        assert "api.groq.com" in shadow.network_egress_hosts
        serialized_summary_check = json.dumps(cp_data, default=str) + json.dumps(app_logs, default=str)
        assert "gsk_super_secret_should_never_persist_123456" not in serialized_summary_check
        assert "tok_shadow_secret_987654321" not in serialized_summary_check
        assert "sk-proj-secret1234567890" not in serialized_summary_check

        summary = adapter.build_summary(cfg, identity, workloads, arm_data=cp_data)
        reg_store = AIRegistryStore(db_path=tmp_path / "reg.sqlite3")
        reg_records = reg_store.reconcile_posture(summary, root_dir=tmp_path)
        reg_by_name = {r.name: r for r in reg_records}
        assert reg_by_name["cr-policy-rag"].iac_matched is True
        assert reg_by_name["cr-policy-rag"].validation_status == "APPROVED_AI"
        assert reg_by_name["cr-shadow-groq"].iac_matched is False
        assert reg_by_name["cr-shadow-groq"].validation_status == "SHADOW_AI"
        assert reg_by_name["cr-shadow-groq"].asset_id == f"gcp:{FAKE_GCP_PROJECT}:cr-shadow-groq"

        drift = compare_posture_snapshots(summary, None)
        assets = normalize_posture_with_root(adapter, summary, drift, reg_records, cp_data, tmp_path)
        assets_by_name = {a.name: a for a in assets}

        # CommonAssetRecord schema validation
        on_disk_schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        assert on_disk_schema == CommonAssetRecord.model_json_schema()

        for asset in assets:
            assert asset.platform == "gcp"
            assert asset.asset_id.startswith(f"gcp:{FAKE_GCP_PROJECT}:")
            assert asset.redaction_applied is True
            assert asset.prompts_ref.startswith("sha256:")
            CommonAssetRecord.model_validate(asset.model_dump())

        assert assets_by_name["cr-shadow-groq"].embedded_secret_flag is True
        assert "gcp_env:GROQ_API_KEY" in assets_by_name["cr-shadow-groq"].embedded_secret_locations
        assert assets_by_name["cr-policy-rag"].iac_source.iac_matched is True
        assert "main.tf:" in assets_by_name["cr-policy-rag"].iac_source.source
        assert assets_by_name["ep-gemini-prod"].exposure == "managed_service"
        assert any(g["type"] == "gcp_model_armor" for g in assets_by_name["ep-gemini-prod"].guardrails_attached)
        assert "C06" in assets_by_name["ep-gemini-prod"].collected_by
        assert "R14" in assets_by_name["ep-gemini-prod"].collected_by

        # AI Passports (Agent vs Non-Agent)
        passports = build_passports(summary, assets, registry_records=reg_records)
        psp_by_name = {p.name: p for p in passports}
        assert psp_by_name["re-triage-crew"].classification == "AI_AGENT"
        assert psp_by_name["re-triage-crew"].tools_and_mcp is not None
        assert psp_by_name["cr-policy-rag"].classification == "NON_AGENT_AI_SYSTEM"
        assert psp_by_name["cr-policy-rag"].tools_and_mcp is None

        # CycloneDX 1.7 AI-BOM
        bom = build_cyclonedx_aibom(summary, assets, passports)
        assert bom["bomFormat"] == "CycloneDX"
        assert bom["specVersion"] == "1.7"
        assert bom["metadata"]["component"]["bom-ref"] == f"gcp-project:{FAKE_GCP_PROJECT}"
        svc_by_name = {s["name"]: s for s in bom["services"]}
        assert svc_by_name["ep-gemini-prod"]["trustZone"] == "gcp-project"
        assert svc_by_name["ep-gemini-prod"]["x-trust-boundary"] is False
        assert svc_by_name["api.groq.com"]["trustZone"] == "external-public"
        assert svc_by_name["api.groq.com"]["x-trust-boundary"] is True

        # Capabilities report
        caps = adapter.build_capabilities(summary, arm_data=cp_data)
        assert caps.platform == "gcp"
        assert caps.identity_posture["project_id"] == FAKE_GCP_PROJECT


def normalize_posture_with_root(adapter, summary, drift, reg_records, cp_data, root_dir):
    from normalizer import normalize_posture

    return normalize_posture(
        summary,
        drift=drift,
        registry_records=reg_records,
        arm_data=cp_data,
        platform="gcp",
        root_dir=root_dir,
    )


def test_cli_platform_gcp_and_azure_default(tmp_path, monkeypatch, capsys):
    # Default parser platform is azure
    parser = cli.build_parser()
    assert parser.parse_args(["capabilities"]).platform == "azure"
    assert parser.parse_args(["--platform", "gcp", "capabilities"]).platform == "gcp"

    # init --platform gcp
    env_file = tmp_path / "gcp.env"
    assert cli.main(["--platform", "gcp", "init", "--env-file", str(env_file), "--project-id", FAKE_GCP_PROJECT]) == 0
    out_init = capsys.readouterr().out
    assert "GCP_PROJECT_ID=proj-ai-prod-01" in env_file.read_text(encoding="utf-8")
    assert "gcloud projects add-iam-policy-binding" in out_init

    # capabilities --platform gcp --json (offline fallback works even without live GCP creds)
    monkeypatch.setattr(cli, "_live_gcp_posture", None)
    monkeypatch.setattr(cli, "_last_gcp_data", None)
    monkeypatch.delenv("GCP_PROJECT_ID", raising=False)
    monkeypatch.delenv("GOOGLE_CLOUD_PROJECT", raising=False)
    assert cli.main(["--platform", "gcp", "capabilities", "--json"]) == 0
    caps_json = json.loads(capsys.readouterr().out)
    assert caps_json["platform"] == "gcp"
    assert len(caps_json["framework_pieces"]) == 9

    # Wire mock HTTP transport for verify-identity, scan, export --platform gcp
    transport, _ = _build_gcp_mock_transport()
    monkeypatch.setenv("GCP_PROJECT_ID", FAKE_GCP_PROJECT)
    monkeypatch.setenv("GCP_ACCESS_TOKEN", "mock-cli-token")

    orig_http_init = GCPHttpClient.__init__

    def _patched_http_init(self, cfg, **kwargs):
        kwargs.setdefault("transport", transport)
        orig_http_init(self, cfg, **kwargs)

    monkeypatch.setattr(GCPHttpClient, "__init__", _patched_http_init)
    monkeypatch.setattr(cli, "_live_gcp_posture", None)
    monkeypatch.setattr(cli, "_last_gcp_data", None)

    assert cli.main(["--platform", "gcp", "verify-identity", "--json"]) == 0
    ident_out = json.loads(capsys.readouterr().out)
    assert ident_out["is_least_privilege_reader"] is True

    assert cli.main(["--platform", "gcp", "scan", "--format", "json"]) == 0
    scan_out = json.loads(capsys.readouterr().out)
    assert scan_out["subscription_id"] == FAKE_GCP_PROJECT
    assert scan_out["total_workloads"] >= 5

    assert cli.main(["--platform", "gcp", "export", "--kind", "aibom"]) == 0
    bom_out = json.loads(capsys.readouterr().out)
    assert bom_out["specVersion"] == "1.7"
    assert bom_out["metadata"]["component"]["bom-ref"] == f"gcp-project:{FAKE_GCP_PROJECT}"
