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
    enable_floor_setting: bool = True,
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

        # Cloud Asset Inventory v1 searchAllResources (supports POST + X-HTTP-Method-Override: GET and GET)
        if "cloudasset.googleapis.com/v1/" in url and ":searchAllResources" in url:
            body_json = json.loads(request.content.decode("utf-8") or "{}") if request.content else {}
            page_token = str(body_json.get("pageToken") or request.url.params.get("pageToken", ""))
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

        # Model Armor global floorSetting
        if "modelarmor.googleapis.com/v1/" in url and url.endswith("/floorSetting"):
            if deny_model_armor:
                return httpx.Response(403, json={"error": {"message": "Permission modelarmor.floorSettings.get denied"}})
            return httpx.Response(
                200,
                json={
                    "name": f"projects/{FAKE_GCP_PROJECT}/locations/global/floorSetting",
                    "enableFloorSettingEnforcement": enable_floor_setting,
                    "integratedServices": ["AI_PLATFORM"],
                    "aiPlatformFloorSetting": {
                        "inspectAndBlock": enable_floor_setting,
                        "enableCloudLogging": enable_floor_setting,
                    },
                    "filterConfig": {
                        "piAndJailbreakFilterSettings": {"filterEnforcement": "ENABLED"},
                    },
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
                                "resource": {"type": "dns_query", "labels": {"target_name": "clouddns-zone"}},
                                "jsonPayload": {
                                    "queryName": "api.groq.com.",
                                    "sourceIP": "10.128.0.15",
                                    "sourceNetwork": "vpc-ai",
                                    "vmInstanceName": "329088982544.cr-shadow-groq",
                                    "structuredRdata": [{"rvalue": "104.18.10.20", "type": "A", "class": "IN"}],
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
                                    "reporter": "SRC",
                                    "connection": {
                                        "src_ip": "10.128.0.15",
                                        "dest_ip": "104.18.10.20",
                                        "dest_port": 443,
                                        "protocol": 6,
                                    },
                                    "bytes_sent": 4096,
                                    "packets_sent": 12,
                                    "src_vpc": {"subnetwork_name": "sub-ai-apps", "vpc_name": "vpc-ai"},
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
        assert reg_by_name["cr-policy-rag"].governance_state == "PROPOSED_APPROVED"
        assert reg_by_name["cr-policy-rag"].validation_status == "PENDING_REVIEW"
        assert reg_by_name["cr-shadow-groq"].iac_matched is False
        assert reg_by_name["cr-shadow-groq"].governance_state == "UNREGISTERED_IN_GRACE"
        assert reg_by_name["cr-shadow-groq"].validation_status == "PENDING_REVIEW"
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


def test_gcp_cloud_dns_and_vpc_flow_official_schemas_and_no_false_shadow_443():
    from collectors.gcp_network_miner import mine_gcp_network_flows

    seen_filters: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "logging.googleapis.com/v2/entries:list" in url:
            body = json.loads(request.content.decode("utf-8") or "{}")
            flt = str(body.get("filter") or "")
            seen_filters.append(flt)
            if 'resource.type="dns_query"' in flt:
                return httpx.Response(
                    200,
                    json={
                        "entries": [
                            {
                                "timestamp": "2026-12-12T09:10:00Z",
                                "resource": {"type": "dns_query", "labels": {"target_name": "corp-dns-zone"}},
                                "jsonPayload": {
                                    "queryName": "api.openai.com.",
                                    "sourceIP": "10.0.1.10",
                                    "sourceNetwork": "vpc-prod",
                                    "vmInstanceName": "9876543210.vm-ai-proxy",
                                    "structuredRdata": [{"rvalue": "198.51.100.44", "type": "A"}],
                                },
                            },
                            {
                                "timestamp": "2026-12-12T09:10:05Z",
                                "resource": {"type": "dns_query", "labels": {"target_name": "corp-dns-zone"}},
                                "jsonPayload": {
                                    "queryName": "api.anthropic.com.",
                                    "sourceIP": "10.0.1.11",
                                    "sourceNetwork": "vpc-prod",
                                    "vmInstanceName": "11223344.vm-claude-client",
                                    "rdata": "203.0.113.10, 203.0.113.11",
                                },
                            },
                        ]
                    },
                )
            if "vpc_flow_logs_config" in flt:
                return httpx.Response(
                    200,
                    json={
                        "entries": [
                            {
                                "timestamp": "2026-12-12T09:11:00Z",
                                "resource": {"type": "vpc_flow_logs_config", "labels": {"subnetwork_name": "sub-gke"}},
                                "jsonPayload": {
                                    "reporter": "SRC",
                                    "connection": {
                                        "src_ip": "10.0.2.5",
                                        "dest_ip": "198.51.100.44",
                                        "dest_port": 443,
                                    },
                                    "bytes_sent": 2048,
                                    "packets_sent": 5,
                                    "src_vpc": {"subnetwork_name": "sub-gke", "vpc_name": "vpc-prod"},
                                    "src_gke_details": {
                                        "cluster": {"cluster_name": "gke-gpu-cluster"},
                                        "pod": {"pod_name": "agent-pod-0", "pod_namespace": "ai"},
                                        "service": {"service_name": "agent-svc"},
                                    },
                                },
                            },
                            {
                                "timestamp": "2026-12-12T09:12:00Z",
                                "resource": {"type": "gce_subnetwork", "labels": {"subnetwork_name": "sub-web"}},
                                "jsonPayload": {
                                    "reporter": "SRC",
                                    "connection": {
                                        "src_ip": "10.0.3.9",
                                        "dest_ip": "93.184.216.34",
                                        "dest_port": 443,
                                    },
                                    "bytes_sent": 1024,
                                    "packets_sent": 3,
                                    "src_instance": {"vm_name": "web-apt-updater"},
                                },
                            },
                        ]
                    },
                )
            return httpx.Response(200, json={"entries": []})
        return httpx.Response(404, json={})

    cfg = GCPConnectorConfig(project_id=FAKE_GCP_PROJECT, access_token="tok")
    with GCPHttpClient(cfg, transport=httpx.MockTransport(handler)) as client:
        res = mine_gcp_network_flows(cfg, client=client)

    dns_flt = next(f for f in seen_filters if 'resource.type="dns_query"' in f)
    assert "jsonPayload.queryName:" in dns_flt
    vpc_flt = next(f for f in seen_filters if "vpc_flow_logs_config" in f)
    assert 'jsonPayload.reporter="SRC"' in vpc_flt
    assert "jsonPayload.connection.dest_port=443" in vpc_flt

    dns_by_hint = {r.workload_hint: r for r in res["dns_flows"]}
    assert "vm-ai-proxy" in dns_by_hint
    assert dns_by_hint["vm-ai-proxy"].dns_zone == "corp-dns-zone"
    assert dns_by_hint["vm-ai-proxy"].vpc_network == "vpc-prod"
    assert dns_by_hint["vm-ai-proxy"].src_subnet == ""
    assert "vm-claude-client" in dns_by_hint
    assert dns_by_hint["vm-claude-client"].dst_ip == "203.0.113.10"

    # Generic unresolved 443 traffic must NOT be marked external AI or leak "external-443"
    web_flows = res["egress_by_workload"]["web-apt-updater"]
    assert web_flows[0].is_external_ai is False
    assert web_flows[0].tls_sni == ""
    assert web_flows[0].bytes_rx == 0

    # GKE source attribution via src_gke_details + DNS-correlated IP -> api.openai.com
    gke_flows = res["egress_by_workload"]["gke-gpu-cluster"]
    assert gke_flows[0].is_external_ai is True
    assert gke_flows[0].tls_sni == "api.openai.com"
    assert gke_flows[0].bytes_tx == 2048
    assert gke_flows[0].flow_count == 5
    assert "agent-svc" in res["egress_by_workload"]


def test_gcp_logging_split_queries_dedupe_nested_otel_and_folder_scope():
    from collectors.gcp_log_miner import mine_gcp_logs

    seen_bodies: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if "logging.googleapis.com/v2/entries:list" in str(request.url):
            body = json.loads(request.content.decode("utf-8") or "{}")
            seen_bodies.append(body)
            flt = str(body.get("filter") or "")
            if "cloudaudit.googleapis.com" in flt:
                return httpx.Response(200, json={"entries": []})
            return httpx.Response(
                200,
                json={
                    "entries": [
                        {
                            "insertId": "ins-nested-1",
                            "timestamp": "2026-12-12T09:01:00Z",
                            "logName": "projects/p/logs/otel",
                            "trace": "projects/p/traces/tr-nested",
                            "spanId": "sp-1",
                            "resource": {"type": "cloud_run_revision", "labels": {"service_name": "cr-nested"}},
                            "jsonPayload": {
                                "gen_ai": {
                                    "operation": {"name": "invoke_agent"},
                                    "system": "gcp.vertex.ai",
                                    "agent": {"name": "RouterAgent"},
                                    "request": {"model": "gemini-2.5-flash"},
                                    "usage": {"input_tokens": 90, "output_tokens": 30},
                                }
                            },
                        },
                        {
                            "insertId": "ins-http-1",
                            "timestamp": "2026-12-12T09:02:00Z",
                            "logName": "projects/p/logs/run.googleapis.com%2Frequests",
                            "resource": {"type": "cloud_run_revision", "labels": {"service_name": "cr-http-shadow"}},
                            "httpRequest": {"requestUrl": "https://api.openai.com/v1/chat/completions"},
                        },
                    ]
                },
            )
        return httpx.Response(404, json={})

    cfg = GCPConnectorConfig(
        project_id=FAKE_GCP_PROJECT,
        folder_id="123456789",
        scope_mode="folder",
        access_token="tok",
    )
    with GCPHttpClient(cfg, transport=httpx.MockTransport(handler)) as client:
        res = mine_gcp_logs(cfg, client=client)

    assert all(b["resourceNames"] == ["folders/123456789"] for b in seen_bodies)
    assert all("OR textPayload:*" not in str(b.get("filter", "")) for b in seen_bodies)
    # Deduped by (insertId, timestamp, logName) across split queries
    assert len(res["traces_by_workload"]["cr-nested"]) == 1
    sp = res["traces_by_workload"]["cr-nested"][0].spans[0]
    assert sp.operation == "invoke_agent"
    assert sp.provider == "gcp.vertex.ai"
    assert sp.agent_name == "RouterAgent"
    assert sp.tokens_in == 90
    assert len(res["shadow_http_hits"]["cr-http-shadow"]) == 1
    assert res["shadow_http_hits"]["cr-http-shadow"][0]["domain"] == "api.openai.com"


def test_gcp_discovery_multi_regions_floor_setting_vertex_schemas_cloud_run_and_cai():
    from analyzer.benchmark_engine import build_posture_summary
    from analyzer.gcp_correlator import _match_key, correlate_gcp_inventory
    from analyzer.remediation_copilot import synthesize_assisted_remediation
    from collectors.gcp_discovery import discover_gcp_control_plane
    from models import AssistedRemediationRequest
    from normalizer import normalize_posture
    from registry import GCP_DISCOVERED_ASSET_TYPES

    # NEW-1: modelarmor.googleapis.com/Template must NOT be in CAI assetTypes
    assert "modelarmor.googleapis.com/Template" not in GCP_DISCOVERED_ASSET_TYPES
    assert "run.googleapis.com/Job" in GCP_DISCOVERED_ASSET_TYPES
    assert "cloudfunctions.googleapis.com/Function" in GCP_DISCOVERED_ASSET_TYPES

    # BUG-10: _match_key must never prefix-collide "app" with "app-billing"
    mapping = {"app": ["v1"], "app-billing": ["v2"], "projects/p/locations/us/services/svc": ["v3"]}
    assert _match_key("app", mapping) == ["v1"]
    assert _match_key("svc", mapping) == ["v3"]

    seen_urls: list[tuple[str, str, dict[str, str], str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        body = request.content.decode("utf-8") if request.content else ""
        seen_urls.append((request.method, url, dict(request.headers), body))

        if ":getIamPolicy" in url:
            return httpx.Response(200, json={"bindings": []})

        if "cloudasset.googleapis.com/v1/" in url and ":searchAllResources" in url:
            assert request.method == "POST"
            assert request.headers.get("x-http-method-override") == "GET"
            return httpx.Response(
                200,
                json={
                    "results": [
                        {
                            "name": "//run.googleapis.com/projects/123456/locations/us-central1/jobs/job-rag-ingest",
                            "assetType": "run.googleapis.com/Job",
                            "project": "projects/123456",
                            "location": "us-central1",
                            "labels": {"workload": "rag-ingest"},
                        },
                        {
                            "name": "//cloudfunctions.googleapis.com/projects/proj-a/locations/us-central1/functions/fn-llm-hook",
                            "assetType": "cloudfunctions.googleapis.com/Function",
                            "project": "projects/999",
                            "location": "us-central1",
                            "labels": {"ai-workload": "true"},
                        },
                        {
                            "name": "//aiplatform.googleapis.com/projects/proj-a/locations/us-central1/customJobs/cj-finetune",
                            "assetType": "aiplatform.googleapis.com/CustomJob",
                            "project": "projects/999",
                            "location": "us-central1",
                        },
                        {
                            "name": "//compute.googleapis.com/projects/proj-a/zones/us-central1-a/instances/vm-gpu-vllm",
                            "assetType": "compute.googleapis.com/Instance",
                            "project": "projects/999",
                            "location": "us-central1-a",
                            "additionalAttributes": {"guestAccelerators": [{"acceleratorType": "nvidia-l4"}]},
                        },
                        {
                            "name": "//compute.googleapis.com/projects/proj-a/zones/us-central1-a/instances/vm-plain-bastion",
                            "assetType": "compute.googleapis.com/Instance",
                            "project": "projects/999",
                            "location": "us-central1-a",
                        },
                        {
                            "name": "//apigateway.googleapis.com/projects/proj-a/locations/us-central1/gateways/gw-ai",
                            "assetType": "apigateway.googleapis.com/Gateway",
                            "project": "projects/999",
                            "location": "us-central1",
                        },
                        {
                            "name": "//aiplatform.googleapis.com/projects/proj-a/locations/asia-southeast1/endpoints/ep-out-of-region",
                            "assetType": "aiplatform.googleapis.com/Endpoint",
                            "project": "projects/999",
                            "location": "asia-southeast1",
                        },
                    ]
                },
            )

        # Model Armor floorSetting disabled everywhere -> standalone templates must NOT be credited
        if "modelarmor.googleapis.com/v1/" in url and url.endswith("/floorSetting"):
            return httpx.Response(200, json={"name": url, "enableFloorSettingEnforcement": False})

        if "modelarmor." in url and url.endswith("/templates"):
            return httpx.Response(
                200,
                json={
                    "templates": [
                        {
                            "name": "projects/proj-a/locations/us-central1/templates/ma-unused",
                            "filterConfig": {"piAndJailbreakFilterSettings": {"filterEnforcement": "ENABLED"}},
                        },
                        {
                            "name": "projects/proj-a/locations/us-central1/templates/ma-bound",
                            "filterConfig": {"piAndJailbreakFilterSettings": {"filterEnforcement": "ENABLED"}},
                        },
                    ]
                },
            )

        if "discoveryengine.googleapis.com" in url and url.endswith("/engines"):
            if "/locations/us/" in url:
                return httpx.Response(
                    200,
                    json={
                        "engines": [
                            {
                                "name": "projects/proj-a/locations/us/collections/default_collection/engines/de-empty-ds",
                                "displayName": "de-empty-ds",
                                "solutionType": "SOLUTION_TYPE_SEARCH",
                                "dataStoreIds": [],
                            }
                        ]
                    },
                )
            return httpx.Response(200, json={"engines": []})

        if "discoveryengine.googleapis.com" in url and url.endswith("/dataStores"):
            if "/locations/us/" in url:
                return httpx.Response(
                    200,
                    json={
                        "dataStores": [
                            {
                                "name": "projects/proj-a/locations/us/collections/default_collection/dataStores/ds-unrelated",
                                "displayName": "ds-unrelated",
                            }
                        ]
                    },
                )
            return httpx.Response(200, json={"dataStores": []})

        if "/reasoningEngines" in url and "us-central1-aiplatform" in url:
            return httpx.Response(
                200,
                json={
                    "reasoningEngines": [
                        {
                            "name": "projects/proj-a/locations/us-central1/reasoningEngines/re-shared-sa",
                            "displayName": "re-shared-sa",
                            "labels": {"model_armor_template": "ma-bound"},
                            "spec": {
                                "agentFramework": "google-adk",
                                "sourceCodeSpec": {
                                    "developerConnectSource": {
                                        "config": {
                                            "gitRepositoryLink": "projects/proj-a/locations/us-central1/connections/gh/gitRepositoryLink/org-repo",
                                            "dir": "agent",
                                            "revision": "main",
                                        }
                                    },
                                    "pythonSpec": {"version": "3.12"},
                                },
                                "containerSpec": {"imageUri": "us-docker.pkg.dev/proj-a/repo/re:v1"},
                            },
                        }
                    ]
                },
            )

        if "/endpoints" in url and "us-central1-aiplatform" in url:
            return httpx.Response(
                200,
                json={
                    "endpoints": [
                        {
                            "name": "projects/proj-a/locations/us-central1/endpoints/ep-ded",
                            "displayName": "ep-ded",
                            "enablePrivateServiceConnect": True,
                            "dedicatedEndpointEnabled": True,
                            "dedicatedEndpointDns": "https://ep-ded.us-central1-123.prediction.vertexai.goog",
                            "genAiAdvancedFeaturesConfig": {"ragConfig": {"enableGroundedness": True}},
                            "deployedModels": [{"id": "1", "displayName": "gemini-2.5-pro", "model": "gemini-2.5-pro"}],
                            "predictRequestResponseLoggingConfig": {"enabled": True, "samplingRate": 0.5},
                        }
                    ]
                },
            )

        if "run.googleapis.com/v2/" in url and "us-central1/services" in url:
            return httpx.Response(
                200,
                json={
                    "services": [
                        {
                            "name": "projects/proj-a/locations/us-central1/services/cr-public-unauth",
                            "uri": "https://cr-public-unauth.a.run.app",
                            "urls": ["https://cr-public-unauth.a.run.app"],
                            "ingress": "INGRESS_TRAFFIC_ALL",
                            "invokerIamDisabled": True,
                            "labels": {"ai-workload": "true"},
                            "template": {
                                "containers": [{"image": "nginx:1.27", "env": [{"name": "GEMINI_MODEL", "value": "gemini-2.5-flash"}]}]
                            },
                        }
                    ]
                },
            )

        if "container.googleapis.com/v1/" in url:
            return httpx.Response(
                200,
                json={
                    "clusters": [
                        {
                            "name": "gke-zonal-gpu",
                            "location": "us-central1-a",
                            "nodePools": [
                                {
                                    "name": "gpu-pool",
                                    "config": {"accelerators": [{"acceleratorType": "nvidia-h100", "acceleratorCount": "2"}]},
                                }
                            ],
                        }
                    ]
                },
            )

        return httpx.Response(200, json={})

    cfg = GCPConnectorConfig(
        project_id="proj-a",
        locations=("global", "us-central1", "europe-west4"),
        access_token="tok",
    )
    with GCPHttpClient(cfg, transport=httpx.MockTransport(handler)) as client:
        cp = discover_gcp_control_plane(cfg, client=client)

    # Regional endpoints never called with global/us/eu; Discovery Engine uses global, us, eu only
    de_urls = [u for _, u, _, _ in seen_urls if "discoveryengine.googleapis.com" in u]
    assert any("https://us-discoveryengine.googleapis.com/v1/projects/proj-a/locations/us/" in u for u in de_urls)
    assert any("https://eu-discoveryengine.googleapis.com/v1/projects/proj-a/locations/eu/" in u for u in de_urls)
    assert not any("us-central1" in u for u in de_urls)
    assert not any("global-aiplatform.googleapis.com" in u for _, u, _, _ in seen_urls)
    assert not any("modelarmor.global.rep.googleapis.com" in u for _, u, _, _ in seen_urls)
    assert any("modelarmor.googleapis.com/v1/projects/proj-a/locations/global/floorSetting" in u for _, u, _, _ in seen_urls)
    assert any("/locations/-/clusters" in u for _, u, _, _ in seen_urls)

    workloads = correlate_gcp_inventory(cp, {}, {})
    by_name = {w.name: w for w in workloads}

    # Discovery Engine with empty dataStoreIds must attach 0 DataStores
    assert by_name["de-empty-ds"].raw_evidence["gcp_resource"]["data_stores"] == []
    # Model Armor disabled floorSetting & unbound -> NOT credited on ep-ded or cr-public-unauth
    assert by_name["ep-ded"].raw_evidence["gcp_resource"]["model_armor_templates"] == []
    assert by_name["cr-public-unauth"].raw_evidence["gcp_resource"]["model_armor_templates"] == []
    # Explicit template binding -> credited on re-shared-sa
    assert by_name["re-shared-sa"].raw_evidence["gcp_resource"]["model_armor_templates"] == ["ma-bound"]
    # ReasoningEngine without traces/audit is NOT masked by `or True`
    assert by_name["re-shared-sa"].app_insights_enabled is False
    # Vertex Endpoint dedicated DNS & top-level enablePrivateServiceConnect
    assert by_name["ep-ded"].raw_evidence["gcp_resource"]["psc_enabled"] is True
    assert "prediction.vertexai.goog" in by_name["ep-ded"].raw_evidence["gcp_resource"]["dedicated_endpoint_dns"]
    # CAI resources consumed and plain VM excluded
    assert "job-rag-ingest" in by_name
    assert "fn-llm-hook" in by_name
    assert "cj-finetune" in by_name
    assert "vm-gpu-vllm" in by_name
    assert "ep-out-of-region" in by_name
    assert "vm-plain-bastion" not in by_name
    assert "gke-zonal-gpu" in by_name

    # Benchmark Engine & Copilot emit gcloud CLI + GCP findings (zero az CLI)
    ident = verify_gcp_readonly_access(cfg, client=GCPHttpClient(cfg, transport=httpx.MockTransport(lambda r: httpx.Response(200, json={"permissions": list(GCP_REQUIRED_READ_PERMISSIONS)}))))
    summary = build_posture_summary(cfg, ident, workloads, arm_data=cp)
    sum_by_name = {w.name: w for w in summary.workloads}

    re_rules = {f.rule_id: f for f in sum_by_name["re-shared-sa"].findings}
    assert "R4-SHARED-SERVICE-AGENT" in re_rules
    assert "R9-DARK-AI-BLINDSPOT" in re_rules
    assert re_rules["R4-SHARED-SERVICE-AGENT"].remediation_kind == "GCLOUD_CLI"
    assert "gcloud " in re_rules["R4-SHARED-SERVICE-AGENT"].remediation_cli

    cr_rules = {f.rule_id: f for f in sum_by_name["cr-public-unauth"].findings}
    assert "R4-DEFAULT-SERVICE-ACCOUNT" in cr_rules
    assert "R4-UNAUTHENTICATED-INGRESS" in cr_rules
    assert not any("az " in f.remediation_cli for w in summary.workloads for f in w.findings)

    copilot_resp = synthesize_assisted_remediation(summary, AssistedRemediationRequest(workload_id=sum_by_name["cr-public-unauth"].id))
    assert "gcloud " in copilot_resp.azure_cli
    assert "resource " in copilot_resp.bicep_patch

    assets = normalize_posture(summary, arm_data=cp, platform="gcp")
    assets_by_name = {a.name: a for a in assets}
    assert "C06" in assets_by_name["re-shared-sa"].collected_by
    assert "R02" in assets_by_name["re-shared-sa"].collected_by
    assert "O07" in assets_by_name["ep-ded"].collected_by
    assert assets_by_name["ep-ded"].field_evidence["models"].confidence == "high"
    assert "C06" not in assets_by_name["ep-ded"].collected_by
    assert assets_by_name["cr-public-unauth"].exposure == "public_endpoint"


def test_gcp_adc_no_false_iam_match_and_tf_id_precedence(tmp_path):
    # NEW-2: ADC with quota_project_id must NOT match project service account bindings
    adc_file = tmp_path / "adc.json"
    adc_file.write_text(
        json.dumps(
            {
                "type": "authorized_user",
                "client_id": "cid",
                "client_secret": "csec",
                "refresh_token": "rtok",
                "quota_project_id": FAKE_GCP_PROJECT,
            }
        ),
        encoding="utf-8",
    )
    cfg = GCPConnectorConfig(project_id=FAKE_GCP_PROJECT, credentials_path=str(adc_file))
    transport, _ = _build_gcp_mock_transport()
    with GCPHttpClient(cfg, transport=transport) as client:
        ident = verify_gcp_readonly_access(cfg, client=client)
    assert ident.client_id == "authorized-user-adc"
    assert not any(r.get("role_name") == "roles/aiplatform.admin" for r in ident.assigned_roles)

    # NEW-5: Terraform ID precedence over display_name & expanded resource aliases
    infra = tmp_path / "infra"
    infra.mkdir()
    (infra / "gcp.tf").write_text(
        "\n".join(
            [
                'resource "google_discovery_engine_chat_engine" "chat" {',
                '  display_name = "Support Bot"',
                '  engine_id    = "de-support-assistant"',
                "}",
                'resource "google_cloud_run_v2_job" "ingest" {',
                '  name = "job-rag-ingest"',
                '  template {',
                '    template {',
                '      containers { name = "worker-ctr" }',
                "    }",
                "  }",
                "}",
                'resource "google_cloudfunctions2_function" "fn" {',
                '  name = "fn-llm-hook"',
                "}",
                'resource "google_compute_instance" "gpu_vm" {',
                '  name = "vm-gpu-vllm"',
                "}",
            ]
        ),
        encoding="utf-8",
    )
    decls = discover_iac_declarations(root_dir=tmp_path)
    assert "de-support-assistant" in decls
    assert decls["de-support-assistant"]["resource_type"] == "discoveryengine.googleapis.com/engine"
    assert "job-rag-ingest" in decls
    assert decls["job-rag-ingest"]["resource_type"] == "run.googleapis.com/job"
    assert "fn-llm-hook" in decls
    assert "vm-gpu-vllm" in decls


def test_gcp_fastapi_endpoints_and_500_workload_scale_benchmark(tmp_path, monkeypatch):
    import time
    from fastapi.testclient import TestClient
    import main as main_mod
    from analyzer.gcp_correlator import correlate_gcp_inventory
    from analyzer.benchmark_engine import build_posture_summary
    from history_store import ScanHistoryStore
    from normalizer import normalize_posture

    transport, _ = _build_gcp_mock_transport()
    monkeypatch.setenv("AISPM_PLATFORM", "gcp")
    monkeypatch.setenv("GCP_PROJECT_ID", FAKE_GCP_PROJECT)
    monkeypatch.setenv("GCP_ACCESS_TOKEN", "mock-api-token")

    orig_http_init = GCPHttpClient.__init__

    def _patched_http_init(self, cfg, **kwargs):
        kwargs.setdefault("transport", transport)
        orig_http_init(self, cfg, **kwargs)

    monkeypatch.setattr(GCPHttpClient, "__init__", _patched_http_init)
    monkeypatch.setattr(main_mod, "_live_posture", None)
    monkeypatch.setattr(main_mod, "_last_arm_data", None)
    monkeypatch.setattr(main_mod, "_last_platform", None)

    hist = ScanHistoryStore(db_path=tmp_path / "gcp_api_hist.sqlite3", max_history=10)
    reg = AIRegistryStore(db_path=tmp_path / "gcp_api_reg.sqlite3")
    main_mod.app.state.history_store = hist
    main_mod.app.state.registry_store = reg
    try:
        with TestClient(main_mod.app) as client:
            h = client.get("/api/health")
            assert h.status_code == 200
            assert h.json() == {"status": "ok", "scanned": False, "platform": "gcp", "storage_backend": "sqlite"}

            ident = client.get("/api/identity")
            assert ident.status_code == 200
            assert ident.json()["is_least_privilege_reader"] is True

            scan = client.post("/api/scan")
            assert scan.status_code == 200
            assert scan.json()["subscription_id"] == FAKE_GCP_PROJECT

            assets = client.get("/api/assets")
            assert assets.status_code == 200
            assert all(a["platform"] == "gcp" for a in assets.json())

            passports = client.get("/api/passports")
            assert passports.status_code == 200
            assert len(passports.json()) >= 5

            aibom = client.get("/api/aibom")
            assert aibom.status_code == 200
            assert aibom.json()["specVersion"] == "1.7"

            reg_res = client.get("/api/registry")
            assert reg_res.status_code == 200
            assert reg_res.json()["summary"]["total"] >= 5

            caps = client.get("/api/capabilities")
            assert caps.status_code == 200
            assert caps.json()["platform"] == "gcp"
    finally:
        main_mod.app.state.history_store = None
        main_mod.app.state.registry_store = None

    # 500-workload scale benchmark
    n = 500
    cp_scale = {
        "platform": "gcp",
        "project_id": FAKE_GCP_PROJECT,
        "cloud_run_services": [
            {
                "id": f"projects/{FAKE_GCP_PROJECT}/locations/us-central1/services/svc-{i:03d}",
                "name": f"svc-{i:03d}",
                "project_id": FAKE_GCP_PROJECT,
                "location": "us-central1",
                "resource_type": "run.googleapis.com/Service",
                "uri": f"https://svc-{i:03d}.a.run.app",
                "ingress": "INGRESS_TRAFFIC_ALL",
                "env_var_names": ["VERTEX_MODEL"],
                "has_otel_env": True,
                "labels": {"ai-workload": "true"},
            }
            for i in range(n)
        ],
    }
    cfg = GCPConnectorConfig(project_id=FAKE_GCP_PROJECT, access_token="tok")
    ident_scale = verify_gcp_readonly_access(cfg, client=GCPHttpClient(cfg, transport=transport))

    t0 = time.perf_counter()
    wls = correlate_gcp_inventory(cp_scale, {}, {})
    assert len(wls) == n
    summary_scale = build_posture_summary(cfg, ident_scale, wls, arm_data=cp_scale)
    assets_scale = normalize_posture(summary_scale, arm_data=cp_scale, platform="gcp", root_dir=tmp_path)
    passports_scale = build_passports(summary_scale, assets_scale)
    bom_scale = build_cyclonedx_aibom(summary_scale, assets_scale, passports_scale)
    elapsed = time.perf_counter() - t0

    assert len(assets_scale) == n
    assert len(passports_scale) == n
    assert len(bom_scale["dependencies"]) == n + 1
    CommonAssetRecord.model_validate(assets_scale[0].model_dump())
    CommonAssetRecord.model_validate(assets_scale[-1].model_dump())
    assert elapsed < 5.0


def test_gemini_and_claude_token_pricing_estimation() -> None:
    from normalizer import _estimate_cost_usd

    cost_pro, _ = _estimate_cost_usd(["gemini-2.5-pro"], 1_000_000, 1_000_000)
    cost_flash, _ = _estimate_cost_usd(["gemini-2.5-flash"], 1_000_000, 1_000_000)
    cost_claude, _ = _estimate_cost_usd(["claude-3-7-sonnet"], 1_000_000, 1_000_000)
    assert cost_pro == pytest.approx(11.25, rel=1e-3)
    assert cost_flash > 0.0
    assert cost_claude == pytest.approx(18.0, rel=1e-3)


def test_discovery_engine_observability_gateway_and_v1alpha_agents(tmp_path: Path) -> None:
    from analyzer.benchmark_engine import build_posture_summary, evaluate_workload
    from analyzer.gcp_correlator import correlate_gcp_inventory
    from collectors.gcp_discovery import discover_gcp_control_plane
    from normalizer import normalize_posture

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if ":getIamPolicy" in url:
            return httpx.Response(200, json={"bindings": [], "auditConfigs": []})
        if "/discoveryengine.googleapis.com/v1/" in url and url.endswith("/engines"):
            return httpx.Response(
                200,
                json={
                    "engines": [
                        {
                            "name": f"projects/{FAKE_GCP_PROJECT}/locations/global/collections/default_collection/engines/eng-sensitive",
                            "displayName": "eng-sensitive",
                            "solutionType": "SOLUTION_TYPE_CHAT",
                            "chatEngineConfig": {"agentCreationConfig": {}},
                            "dataStoreIds": ["ds-corp"],
                            "observabilityConfig": {
                                "observabilityEnabled": False,
                                "sensitiveLoggingEnabled": True,
                            },
                            "agentGatewaySetting": {
                                "defaultEgressAgentGateway": {
                                    "name": f"projects/{FAKE_GCP_PROJECT}/locations/global/agentGateways/mcp-egress-gw"
                                }
                            },
                        },
                        {
                            "name": f"projects/{FAKE_GCP_PROJECT}/locations/global/collections/default_collection/engines/eng-healthy",
                            "displayName": "eng-healthy",
                            "solutionType": "SOLUTION_TYPE_CHAT",
                            "chatEngineConfig": {},
                            "observabilityConfig": {
                                "observabilityEnabled": True,
                                "sensitiveLoggingEnabled": False,
                            },
                        },
                    ]
                },
            )
        if url.endswith("/engines/eng-sensitive/assistants"):
            return httpx.Response(
                200,
                json={
                    "assistants": [
                        {
                            "name": f"projects/{FAKE_GCP_PROJECT}/locations/global/collections/default_collection/engines/eng-sensitive/assistants/default_assistant",
                            "displayName": "default_assistant",
                        }
                    ]
                },
            )
        if "/v1alpha/" in url and url.endswith("/assistants/default_assistant/agents"):
            return httpx.Response(
                200,
                json={
                    "agents": [
                        {
                            "name": f"projects/{FAKE_GCP_PROJECT}/locations/global/collections/default_collection/engines/eng-sensitive/assistants/default_assistant/agents/ge-agent-1",
                            "displayName": "ge-agent-1",
                            "state": "ENABLED",
                        }
                    ]
                },
            )
        if url.endswith("/dataStores"):
            return httpx.Response(
                200,
                json={"dataStores": [{"name": f"projects/{FAKE_GCP_PROJECT}/locations/global/collections/default_collection/dataStores/ds-corp", "displayName": "ds-corp"}]},
            )
        if "testIamPermissions" in url:
            return httpx.Response(200, json={"permissions": list(GCP_REQUIRED_READ_PERMISSIONS)})
        return httpx.Response(200, json={})

    cfg = GCPConnectorConfig(project_id=FAKE_GCP_PROJECT, locations=["us-central1"], access_token="tok")
    transport = httpx.MockTransport(handler)
    client = GCPHttpClient(cfg, transport=transport)
    ident = verify_gcp_readonly_access(cfg, client=client)
    cp = discover_gcp_control_plane(cfg, client=client)
    workloads = correlate_gcp_inventory(cp, {}, {})

    by_name = {w.name: w for w in workloads}
    assert by_name["eng-sensitive"].app_insights_enabled is False
    assert by_name["eng-healthy"].app_insights_enabled is True
    assert "ge-agent-1" in by_name
    assert by_name["ge-agent-1"].resource_type == "discoveryengine.googleapis.com/Agent"
    assert by_name["ge-agent-1"].is_agent is True

    findings_sens = evaluate_workload(by_name["eng-sensitive"], FAKE_GCP_PROJECT).findings
    assert any(f.rule_id == "R7B-SENSITIVE-OBSERVABILITY-LOGGING" for f in findings_sens)
    findings_healthy = evaluate_workload(by_name["eng-healthy"], FAKE_GCP_PROJECT).findings
    assert not any(f.rule_id == "R7B-SENSITIVE-OBSERVABILITY-LOGGING" for f in findings_healthy)

    summary = build_posture_summary(cfg, ident, workloads, arm_data=cp)
    assets = normalize_posture(summary, arm_data=cp, platform="gcp", root_dir=tmp_path)
    sens_asset = next(a for a in assets if a.name == "eng-sensitive")
    assert any(m.transport == "agent_gateway" for m in sens_asset.mcp_servers)


def test_cloud_functions_v2_execution_role_and_default_sa() -> None:
    from analyzer.benchmark_engine import evaluate_workload
    from analyzer.gcp_correlator import correlate_gcp_inventory
    from collectors.gcp_discovery import discover_gcp_control_plane

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if ":getIamPolicy" in url:
            return httpx.Response(
                200,
                json={
                    "bindings": [
                        {
                            "role": "roles/aiplatform.user",
                            "members": [f"serviceAccount:fn-role-sa@{FAKE_GCP_PROJECT}.iam.gserviceaccount.com"],
                        }
                    ]
                },
            )
        if "cloudfunctions.googleapis.com/v2/" in url and url.endswith("/functions"):
            return httpx.Response(
                200,
                json={
                    "functions": [
                        {
                            "name": f"projects/{FAKE_GCP_PROJECT}/locations/us-central1/functions/fn-role-based",
                            "serviceConfig": {
                                "uri": "https://fn-role-based-abc.a.run.app",
                                "serviceAccountEmail": f"fn-role-sa@{FAKE_GCP_PROJECT}.iam.gserviceaccount.com",
                                "ingressSettings": "ALLOW_INTERNAL_ONLY",
                                "environmentVariables": {"ENV": "prod", "OTEL_EXPORTER_OTLP_ENDPOINT": "https://telemetry.googleapis.com"},
                            },
                            "buildConfig": {"runtime": "python312"},
                        },
                        {
                            "name": f"projects/{FAKE_GCP_PROJECT}/locations/us-central1/functions/fn-default-sa",
                            "serviceConfig": {
                                "uri": "https://fn-default-sa-abc.a.run.app",
                                "serviceAccountEmail": "",
                                "ingressSettings": "ALLOW_ALL",
                                "environmentVariables": {"VERTEX_PROJECT": FAKE_GCP_PROJECT},
                            },
                            "buildConfig": {"runtime": "python312"},
                        },
                    ]
                },
            )
        return httpx.Response(200, json={})

    cfg = GCPConnectorConfig(project_id=FAKE_GCP_PROJECT, locations=["us-central1"], access_token="tok")
    client = GCPHttpClient(cfg, transport=httpx.MockTransport(handler))
    cp = discover_gcp_control_plane(cfg, client=client)
    workloads = correlate_gcp_inventory(cp, {}, {})
    by_name = {w.name: w for w in workloads}

    assert "fn-role-based" in by_name
    assert by_name["fn-role-based"].raw_evidence["gcp_resource"]["has_ai_execution_role"] is True
    assert "fn-default-sa" in by_name

    f_default = evaluate_workload(by_name["fn-default-sa"], FAKE_GCP_PROJECT).findings
    r4 = next(f for f in f_default if f.rule_id == "R4-DEFAULT-SERVICE-ACCOUNT")
    assert "gcloud functions deploy fn-default-sa --gen2" in (r4.remediation_cli or "")


def test_cloud_nat_firewall_egress_and_orphan_shadow_vm_detection() -> None:
    from analyzer.gcp_correlator import correlate_gcp_inventory
    from collectors.gcp_network_miner import mine_gcp_network_flows

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url.endswith("entries:list"):
            body = json.loads(request.content.decode("utf-8"))
            flt = body.get("filter", "")
            if 'resource.type="dns_query"' in flt:
                return httpx.Response(
                    200,
                    json={
                        "entries": [
                            {
                                "timestamp": "2026-12-15T09:00:00Z",
                                "resource": {"labels": {"source_type": "gce_vm"}},
                                "jsonPayload": {
                                    "queryName": "generativelanguage.googleapis.com.",
                                    "sourceIP": "10.128.0.15",
                                    "vmInstanceName": "123456.rogue-gemini-vm",
                                    "rdata": "",
                                    "structuredRdata": [{"rvalue": "172.217.16.10", "rtype": "A"}],
                                },
                            }
                        ]
                    },
                )
            if 'resource.type="nat_gateway"' in flt:
                return httpx.Response(
                    200,
                    json={
                        "entries": [
                            {
                                "timestamp": "2026-12-15T09:01:00Z",
                                "jsonPayload": {
                                    "allocation": {"source_ip": "10.128.0.15"},
                                    "connection": {"dest_ip": "172.217.16.10", "dest_port": 443},
                                    "endpoint": {"vm_name": "rogue-gemini-vm"},
                                },
                            }
                        ]
                    },
                )
            if "compute.googleapis.com%2Ffirewall" in flt:
                return httpx.Response(
                    200,
                    json={
                        "entries": [
                            {
                                "timestamp": "2026-12-15T09:02:00Z",
                                "logName": f"projects/{FAKE_GCP_PROJECT}/logs/compute.googleapis.com%2Ffirewall",
                                "jsonPayload": {
                                    "disposition": "ALLOWED",
                                    "instance": {"vm_name": "rogue-gemini-vm"},
                                    "connection": {"src_ip": "10.128.0.15", "dest_ip": "172.217.16.10", "dest_port": 443},
                                },
                            }
                        ]
                    },
                )
        return httpx.Response(200, json={})

    cfg = GCPConnectorConfig(project_id=FAKE_GCP_PROJECT, access_token="tok")
    client = GCPHttpClient(cfg, transport=httpx.MockTransport(handler))
    net = mine_gcp_network_flows(cfg, client=client, hours=24)

    assert len(net["nat_flows"]) == 1
    assert len(net["firewall_flows"]) == 1

    workloads = correlate_gcp_inventory({"project_id": FAKE_GCP_PROJECT}, {}, net)
    rogue = next(w for w in workloads if w.name == "rogue-gemini-vm")
    assert rogue.is_shadow_ai is True
    assert rogue.workload_kind == "STEALTH_SHADOW_LLM"
    assert "generativelanguage.googleapis.com" in rogue.network_egress_hosts
    assert "gemini-developer-api" in rogue.models


def test_cloud_monitoring_time_series_and_http_400_ignore(tmp_path: Path) -> None:
    from analyzer.benchmark_engine import build_posture_summary
    from analyzer.gcp_correlator import correlate_gcp_inventory
    from collectors.gcp_log_miner import mine_gcp_logs
    from normalizer import normalize_posture

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "/timeSeries" in url:
            if "prediction_count" in url:
                return httpx.Response(
                    200,
                    json={
                        "timeSeries": [
                            {
                                "resource": {"type": "aiplatform.googleapis.com/Endpoint", "labels": {"endpoint_id": "ep-monitored"}},
                                "points": [
                                    {"interval": {"endTime": "2026-12-15T10:00:00Z"}, "value": {"int64Value": "42"}}
                                ],
                            }
                        ]
                    },
                )
            return httpx.Response(400, json={"error": {"code": 400, "message": "Metric descriptor not found"}})
        if "testIamPermissions" in url:
            return httpx.Response(200, json={"permissions": list(GCP_REQUIRED_READ_PERMISSIONS)})
        return httpx.Response(200, json={})

    cfg = GCPConnectorConfig(project_id=FAKE_GCP_PROJECT, access_token="tok")
    client = GCPHttpClient(cfg, transport=httpx.MockTransport(handler))
    ident = verify_gcp_readonly_access(cfg, client=client)
    app_logs = mine_gcp_logs(cfg, client=client, hours=24)

    assert app_logs["metrics_by_resource"]["ep-monitored"]["call_count_24h"] == 42
    # HTTP 400 with ignore_statuses=(400, 403, 404) must not leave a noisy 400 crash
    assert not any("HTTP 400" in w for w in app_logs["permission_warnings"])

    cp = {
        "platform": "gcp",
        "project_id": FAKE_GCP_PROJECT,
        "vertex_endpoints": [
            {
                "id": f"projects/{FAKE_GCP_PROJECT}/locations/us-central1/endpoints/ep-monitored",
                "name": "ep-monitored",
                "resource_short_name": "ep-monitored",
                "project_id": FAKE_GCP_PROJECT,
                "location": "us-central1",
                "logging_enabled": False,
                "deployed_models": [{"display_name": "gemini-2.5-flash"}],
            }
        ],
    }
    workloads = correlate_gcp_inventory(cp, app_logs, {})
    ep_wl = workloads[0]
    assert ep_wl.call_count_24h == 42
    assert "Cloud Monitoring" in ep_wl.discovery_sources

    summary = build_posture_summary(cfg, ident, workloads, arm_data=cp)
    assets = normalize_posture(summary, arm_data=cp, platform="gcp", root_dir=tmp_path)
    assert "R14" in assets[0].collected_by
    assert assets[0].last_activity == "2026-12-15T10:00:00Z"


def test_vpc_sc_org_policy_scc_v2_cai_feeds_and_audit_configs(tmp_path: Path) -> None:
    from analyzer.benchmark_engine import build_posture_summary
    from analyzer.gcp_correlator import correlate_gcp_inventory
    from collectors.gcp_discovery import discover_gcp_control_plane
    from normalizer import build_capabilities_report, normalize_posture

    ep_rid = f"projects/{FAKE_GCP_PROJECT}/locations/us-central1/endpoints/ep-gov"

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "testIamPermissions" in url:
            return httpx.Response(200, json={"permissions": [*GCP_REQUIRED_READ_PERMISSIONS, *GCP_OPTIONAL_READ_PERMISSIONS]})
        if ":getIamPolicy" in url:
            return httpx.Response(
                200,
                json={
                    "bindings": [],
                    "auditConfigs": [{"service": "aiplatform.googleapis.com", "auditLogConfigs": [{"logType": "DATA_READ"}]}],
                },
            )
        if "cloudasset.googleapis.com/v1/" in url and url.endswith("/feeds"):
            return httpx.Response(200, json={"feeds": [{"name": f"projects/{FAKE_GCP_PROJECT}/feeds/ai-feed"}]})
        if "accesscontextmanager.googleapis.com/v1/" in url:
            return httpx.Response(
                200,
                json={
                    "name": "accessPolicies/123/servicePerimeters/ai_perimeter",
                    "status": {"restrictedServices": ["aiplatform.googleapis.com"]},
                },
            )
        if "orgpolicy.googleapis.com/v2/" in url and url.endswith("/policies"):
            return httpx.Response(
                200,
                json={
                    "policies": [
                        {
                            "name": f"projects/{FAKE_GCP_PROJECT}/policies/constraints/gcp.restrictServiceUsage",
                            "spec": {"rules": [{"denyAll": True}]},
                        }
                    ]
                },
            )
        if "securitycenter.googleapis.com/v2/" in url and "/findings" in url:
            return httpx.Response(
                200,
                json={
                    "listFindingsResults": [
                        {
                            "finding": {
                                "name": f"projects/{FAKE_GCP_PROJECT}/sources/s1/locations/global/findings/f1",
                                "category": "PUBLIC_VERTEX_ENDPOINT",
                                "severity": "HIGH",
                                "state": "ACTIVE",
                                "resourceName": f"//aiplatform.googleapis.com/{ep_rid}",
                            }
                        }
                    ]
                },
            )
        if "aiplatform.googleapis.com/v1/" in url and url.endswith("/endpoints"):
            return httpx.Response(
                200,
                json={
                    "endpoints": [
                        {
                            "name": ep_rid,
                            "displayName": "ep-gov",
                            "deployedModels": [{"displayName": "gemini-2.5-pro"}],
                        }
                    ]
                },
            )
        return httpx.Response(200, json={})

    cfg = GCPConnectorConfig(project_id=FAKE_GCP_PROJECT, locations=["us-central1"], access_token="tok")
    client = GCPHttpClient(cfg, transport=httpx.MockTransport(handler))
    ident = verify_gcp_readonly_access(cfg, client=client)
    cp = discover_gcp_control_plane(cfg, client=client)

    assert cp["vpc_sc_perimeters"][FAKE_GCP_PROJECT]["protected"] is True
    assert len(cp["cai_feeds"]) == 1
    assert cp["project_audit_configs"][FAKE_GCP_PROJECT]["aiplatform_data_access"] is True
    assert len(cp["org_policies"]) == 1
    assert len(cp["scc_findings"]) == 1

    workloads = correlate_gcp_inventory(cp, {}, {})
    summary = build_posture_summary(cfg, ident, workloads, arm_data=cp)
    assets = normalize_posture(summary, arm_data=cp, platform="gcp", root_dir=tmp_path)
    gov_asset = next(a for a in assets if a.name == "ep-gov")

    assert gov_asset.exposure == "managed_service"
    for mid in ("C01", "C03", "R08", "R14"):
        assert mid in gov_asset.collected_by
    assert any(f.rule_id == "R11-SCC-ACTIVE-FINDING" for f in workloads[0].findings)

    caps = build_capabilities_report(summary, arm_data=cp, platform="gcp")
    surface_map = {s["surface"]: s["active_in_scan"] for s in caps.azure_surfaces_covered}
    assert surface_map["VPC Service Controls, Org Policy & SCC Posture"] is True


def test_extended_cai_bigquery_ml_artifact_image_managed_ai_and_created_by(tmp_path: Path) -> None:
    from analyzer.benchmark_engine import build_posture_summary
    from analyzer.gcp_correlator import correlate_gcp_inventory
    from collectors.gcp_log_miner import mine_gcp_logs
    from normalizer import normalize_posture

    infra_dir = tmp_path / "infra"
    infra_dir.mkdir(parents=True, exist_ok=True)
    tf_file = infra_dir / "main.tf"
    tf_file.write_text(
        'resource "google_dialogflow_cx_agent" "support_cx" {\n  display_name = "support-cx"\n}\n',
        encoding="utf-8",
    )
    decls = discover_iac_declarations(tmp_path)
    assert any(d["resource_type"] == "dialogflow.googleapis.com/agent" for d in decls.values())

    ep_id = f"projects/{FAKE_GCP_PROJECT}/locations/us-central1/endpoints/ep-owner"

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url.endswith("entries:list"):
            body = json.loads(request.content.decode("utf-8"))
            flt = body.get("filter", "")
            if "cloudaudit.googleapis.com" in flt:
                return httpx.Response(
                    200,
                    json={
                        "entries": [
                            {
                                "timestamp": "2026-12-10T08:00:00Z",
                                "logName": f"projects/{FAKE_GCP_PROJECT}/logs/cloudaudit.googleapis.com%2Factivity",
                                "protoPayload": {
                                    "serviceName": "aiplatform.googleapis.com",
                                    "methodName": "google.cloud.aiplatform.v1.EndpointService.CreateEndpoint",
                                    "resourceName": ep_id,
                                    "authenticationInfo": {"principalEmail": "creator@corp.com"},
                                },
                            },
                            {
                                "timestamp": "2026-12-15T08:00:00Z",
                                "logName": f"projects/{FAKE_GCP_PROJECT}/logs/cloudaudit.googleapis.com%2Factivity",
                                "protoPayload": {
                                    "serviceName": "aiplatform.googleapis.com",
                                    "methodName": "google.cloud.aiplatform.v1.EndpointService.UpdateEndpoint",
                                    "resourceName": ep_id,
                                    "authenticationInfo": {"principalEmail": "updater@corp.com"},
                                },
                            },
                            {
                                "timestamp": "2026-12-15T08:30:00Z",
                                "logName": f"projects/{FAKE_GCP_PROJECT}/logs/cloudaudit.googleapis.com%2Fdata_access",
                                "protoPayload": {
                                    "serviceName": "vision.googleapis.com",
                                    "methodName": "google.cloud.vision.v1.ImageAnnotator.BatchAnnotateImages",
                                    "resourceName": f"projects/{FAKE_GCP_PROJECT}",
                                    "authenticationInfo": {"principalEmail": "ocr-worker@corp.com"},
                                },
                            },
                        ]
                    },
                )
        if "testIamPermissions" in url:
            return httpx.Response(200, json={"permissions": list(GCP_REQUIRED_READ_PERMISSIONS)})
        return httpx.Response(200, json={})

    cfg = GCPConnectorConfig(project_id=FAKE_GCP_PROJECT, access_token="tok")
    client = GCPHttpClient(cfg, transport=httpx.MockTransport(handler))
    ident = verify_gcp_readonly_access(cfg, client=client)
    app_logs = mine_gcp_logs(cfg, client=client, hours=24)

    cp = {
        "platform": "gcp",
        "project_id": FAKE_GCP_PROJECT,
        "vertex_endpoints": [
            {
                "id": ep_id,
                "name": "ep-owner",
                "resource_short_name": "ep-owner",
                "project_id": FAKE_GCP_PROJECT,
                "location": "us-central1",
                "logging_enabled": True,
                "deployed_models": [{"display_name": "gemini-2.5-flash"}],
            }
        ],
        "cai_resources": [
            {
                "name": f"//bigquery.googleapis.com/projects/{FAKE_GCP_PROJECT}/datasets/ds1/models/churn-bqml",
                "assetType": "bigquery.googleapis.com/Model",
                "displayName": "churn-bqml",
                "location": "us",
            },
            {
                "name": f"//dialogflow.googleapis.com/projects/{FAKE_GCP_PROJECT}/locations/global/agents/support-cx",
                "assetType": "dialogflow.googleapis.com/Agent",
                "displayName": "support-cx",
                "location": "global",
            },
            {
                "name": f"//documentai.googleapis.com/projects/{FAKE_GCP_PROJECT}/locations/us/processors/invoice-ocr",
                "assetType": "documentai.googleapis.com/Processor",
                "displayName": "invoice-ocr",
                "location": "us",
            },
            {
                "name": f"//artifactregistry.googleapis.com/projects/{FAKE_GCP_PROJECT}/locations/us-central1/repositories/ml/dockerImages/vllm-server@sha256:abc",
                "assetType": "artifactregistry.googleapis.com/DockerImage",
                "displayName": "vllm-server",
                "location": "us-central1",
            },
            {
                "name": f"//aiplatform.googleapis.com/projects/{FAKE_GCP_PROJECT}/locations/us-central1/indexes/kb-index",
                "assetType": "aiplatform.googleapis.com/Index",
                "displayName": "kb-index",
                "location": "us-central1",
            },
        ],
    }

    workloads = correlate_gcp_inventory(cp, app_logs, {})
    summary = build_posture_summary(cfg, ident, workloads, arm_data=cp)
    assets = normalize_posture(summary, arm_data=cp, platform="gcp", root_dir=tmp_path)
    by_name = {a.name: a for a in assets}

    assert by_name["ep-owner"].owner is None
    assert by_name["ep-owner"].created_by_hint == "creator@corp.com"
    assert any(ks.name == "kb-index" and ks.kind == "vertex_knowledge_asset" for ks in by_name["ep-owner"].knowledge_sources)
    assert "churn-bqml" in by_name
    assert any(ks.name == "churn-bqml" and ks.kind == "bigquery_ml_model" for ks in by_name["churn-bqml"].knowledge_sources)
    assert "support-cx" in by_name
    assert by_name["support-cx"].iac_source.iac_matched is True
    assert "invoice-ocr" in by_name
    assert "vllm-server" in by_name
    assert "R03" in by_name["vllm-server"].collected_by
    assert "managed-vision-api" in by_name


def test_discover_gcp_control_plane_extracts_cai_artifact_image_project_and_location() -> None:
    from collectors.gcp_discovery import discover_gcp_control_plane

    cfg = GCPConnectorConfig(project_id=FAKE_GCP_PROJECT, project_ids=(FAKE_GCP_PROJECT,), access_token="ya29.fake")

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "cloudasset.googleapis.com" and request.url.path.endswith(":searchAllResources"):
            return httpx.Response(
                200,
                json={
                    "results": [
                        {
                            "name": f"//artifactregistry.googleapis.com/projects/{FAKE_GCP_PROJECT}/locations/asia-south1/repositories/aispm-workloads/dockerImages/gcp-workloads@sha256:abc",
                            "assetType": "artifactregistry.googleapis.com/DockerImage",
                            "displayName": "gcp-workloads",
                        }
                    ]
                },
            )
        return httpx.Response(200, json={})

    with GCPHttpClient(cfg, transport=httpx.MockTransport(handler)) as client:
        cp = discover_gcp_control_plane(cfg, client=client)

    assert len(cp["artifact_images"]) == 1
    assert cp["artifact_images"][0]["project_id"] == FAKE_GCP_PROJECT
    assert cp["artifact_images"][0]["location"] == "asia-south1"


