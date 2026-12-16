"""Offline tests for GCP multi-surface collectors and error-isolated orchestration."""

from __future__ import annotations

from datetime import datetime, timezone
from types import SimpleNamespace

import collectors.gcp as gcp_pkg
from collectors.gcp import (
    asset_inventory,
    discovery_engine,
    logs_miner,
    network,
    serverless,
    vertex,
)
from collectors.gcp.auth import GcpRestError


def _cfg(**overrides) -> SimpleNamespace:
    base = {
        "project_ids": ("arctic-welder-517806-b8",),
        "org_id": "",
        "wif_audience": "//iam.googleapis.com/projects/123/locations/global/workloadIdentityPools/p/providers/e",
        "reader_sa": "sa-aispm-reader@arctic-welder-517806-b8.iam.gserviceaccount.com",
        "auth_mode": "wif_entra",
        "tenant_id": "tid-1",
        "client_id": "cid-1",
        "client_secret": "sec-1",
        "regions": ("asia-south1",),
    }
    base.update(overrides)
    return SimpleNamespace(**base)


def test_collect_asset_inventory_keys_policies_and_scc(monkeypatch):
    def fake_get_paginated(url: str, _token: str, *, list_key: str, **_kw):
        if ":searchAllResources" in url and "organizations/" in url:
            raise GcpRestError("HTTP 403 org read denied", status_code=403)
        if ":searchAllResources" in url:
            return [
                {
                    "name": "//aiplatform.googleapis.com/projects/arctic-welder-517806-b8/locations/asia-south1/models/m1",
                    "assetType": "aiplatform.googleapis.com/Model",
                    "location": "asia-south1",
                    "labels": {"owner": "sreejesh", "agent": "gemini", "repo": "cloud-connector"},
                },
                {
                    "name": "//vision.googleapis.com/projects/arctic-welder-517806-b8/locations/global/products/v1",
                    "assetType": "vision.googleapis.com/Product",
                    "location": "global",
                    "labels": {},
                },
            ]
        if "documentai.googleapis.com" in url and "/locations/us/" in url:
            return [
                {
                    "name": "projects/arctic-welder-517806-b8/locations/us/processors/proc1",
                    "displayName": "invoice-ocr",
                    "type": "OCR_PROCESSOR",
                    "state": "ENABLED",
                }
            ]
        if "documentai.googleapis.com" in url:
            return []
        if "apikeys.googleapis.com" in url:
            return [
                {
                    "name": "projects/arctic-welder-517806-b8/locations/global/keys/k1",
                    "uid": "uid-k1",
                    "displayName": "unrestricted-gemini-key",
                    "restrictions": {},
                },
                {
                    "name": "projects/arctic-welder-517806-b8/locations/global/keys/k2",
                    "uid": "uid-k2",
                    "displayName": "scoped-maps-key",
                    "restrictions": {"apiTargets": [{"service": "maps-backend.googleapis.com"}]},
                },
            ]
        if "securitycenter.googleapis.com" in url:
            raise GcpRestError("HTTP 403 scc org read denied", status_code=403)
        if "orgpolicy.googleapis.com" in url:
            return [
                {
                    "name": "projects/arctic-welder-517806-b8/policies/iam.disableServiceAccountKeyCreation",
                    "spec": {"rules": [{"enforce": True}]},
                }
            ]
        return []

    eff_urls: list[str] = []

    def fake_get_json(url: str, _t: str, **_kw):
        eff_urls.append(url)
        if url.endswith("/policies/iam.allowedPolicyMemberDomains:getEffectivePolicy"):
            return {
                "name": "projects/arctic-welder-517806-b8/policies/iam.allowedPolicyMemberDomains",
                "spec": {"rules": [{"values": {"allowedValues": ["C01b3viou"]}}]},
            }
        raise GcpRestError("HTTP 404", status_code=404)

    monkeypatch.setattr(asset_inventory, "gcp_get_paginated", fake_get_paginated)
    monkeypatch.setattr(asset_inventory, "gcp_get_json", fake_get_json)

    out = asset_inventory.collect_asset_inventory(_cfg(org_id="377724647044"), "tok")
    assert eff_urls and all("constraints" not in u for u in eff_urls)
    assert len(out["assets"]) == 2
    assert {s["kind"] for s in out["ai_services"]} == {"vision", "document_ai"}
    assert len(out["api_keys"]) == 2
    assert out["api_keys"][0]["unrestricted"] is True
    assert out["api_keys"][0]["allows_generative_language"] is True
    assert out["api_keys"][1]["unrestricted"] is False
    assert out["api_keys"][1]["allows_generative_language"] is False
    assert out["org_policies"]["status"] == "available"
    assert out["org_policies"]["policies"][0]["enforced"] is True
    assert out["scc_status"]["status"] == "not_accessible"
    assert len(out["collector_errors"]) == 2  # org-level CAI 403 + org-level SCC 403 isolated

    proj_only = asset_inventory.collect_asset_inventory(_cfg(org_id=""), "tok")
    assert proj_only["scc_status"]["status"] == "not_accessible"
    assert proj_only["scc_status"]["scope"] == "project"


def test_collect_vertex_ai_and_discovery_engine(monkeypatch):
    def fake_vertex_paginated(url: str, _tok: str, *, list_key: str, **_kw):
        if url.endswith("/models"):
            return [{"name": "projects/p/locations/asia-south1/models/m1", "displayName": "gemini-custom"}]
        if url.endswith("/endpoints"):
            return [
                {
                    "name": "projects/p/locations/asia-south1/endpoints/ep1",
                    "displayName": "support-endpoint",
                    "predictRequestResponseLoggingConfig": {"enabled": False},
                    "deployedModels": [
                        {"id": "dm1", "model": "m1", "displayName": "dep1", "serviceAccount": "sa@p.iam.gserviceaccount.com"}
                    ],
                }
            ]
        if url.endswith("/trainingPipelines"):
            return [{"name": "projects/p/locations/asia-south1/trainingPipelines/tp1", "state": "PIPELINE_STATE_SUCCEEDED"}]
        if "v1beta1" in url and url.endswith("/reasoningEngines"):
            return [{"name": "projects/p/locations/asia-south1/reasoningEngines/re1", "displayName": "triage-agent"}]
        if "v1/" in url and url.endswith("/reasoningEngines"):
            raise GcpRestError("HTTP 404", status_code=404)
        return []

    monkeypatch.setattr(vertex, "gcp_get_paginated", fake_vertex_paginated)
    v_out = vertex.collect_vertex_ai(_cfg(), "tok", regions=["asia-south1"])
    assert len(v_out["models"]) == 1
    assert len(v_out["endpoints"]) == 1
    assert v_out["endpoints"][0]["request_response_logging_enabled"] is False
    assert v_out["endpoints"][0]["public_access"] is True
    assert len(v_out["deployments"]) == 1
    assert len(v_out["jobs_and_pipelines"]) == 1
    assert len(v_out["reasoning_engines"]) == 1

    def fake_de_paginated(url: str, _tok: str, *, list_key: str, **_kw):
        if "/locations/global/" not in url:
            return []
        if url.endswith("/dataStores"):
            return [{"name": "projects/p/locations/global/collections/default_collection/dataStores/ds1", "displayName": "kb"}]
        if url.endswith("/engines"):
            return [
                {
                    "name": "projects/p/locations/global/collections/default_collection/engines/eng1",
                    "displayName": "enterprise-search",
                    "observabilityConfig": {"observabilityEnabled": True},
                }
            ]
        if url.endswith("/assistants"):
            return [{"name": "projects/p/locations/global/collections/default_collection/engines/eng1/assistants/default_assistant"}]
        if url.endswith("/agents"):
            return [{"name": "projects/p/locations/global/collections/default_collection/engines/eng1/assistants/default_assistant/agents/ag1", "displayName": "policy-bot"}]
        return []

    monkeypatch.setattr(discovery_engine, "gcp_get_paginated", fake_de_paginated)
    de_out = discovery_engine.collect_discovery_engine(_cfg(), "tok")
    assert len(de_out["data_stores"]) == 1
    assert len(de_out["engines"]) == 1
    assert len(de_out["assistants"]) == 1
    assert len(de_out["agents"]) == 1
    assert de_out["usage_audit_logging_enabled"] is True


def test_collect_serverless_flags_shadow_public_sa_and_ml_images(monkeypatch):
    def fake_paginated(url: str, _tok: str, *, list_key: str, **_kw):
        if "run.googleapis.com" in url and "/locations/-/" in url:
            return [
                {
                    "name": "projects/arctic-welder-517806-b8/locations/asia-south1/services/run-shadow-groq-bot",
                    "labels": {},
                    "ingress": "INGRESS_TRAFFIC_ALL",
                    "template": {
                        "serviceAccount": "12345-compute@developer.gserviceaccount.com",
                        "containers": [
                            {
                                "image": "asia-south1-docker.pkg.dev/arctic-welder-517806-b8/ml-apps/agent:v1",
                                "env": [
                                    {"name": "GROQ_API_KEY", "value": "plain"},
                                    {"name": "DISABLE_CLOUD_TRACE", "value": "true"},
                                ],
                            }
                        ],
                    },
                },
                {
                    "name": "projects/arctic-welder-517806-b8/locations/asia-south1/services/run-gemini-support-agent",
                    "labels": {"owner": "sreejesh", "agent": "gemini", "repo": "cloud-connector"},
                    "template": {
                        "serviceAccount": "sa-gemini@arctic-welder-517806-b8.iam.gserviceaccount.com",
                        "containers": [
                            {
                                "image": "asia-south1-docker.pkg.dev/arctic-welder-517806-b8/ml-apps/agent:v1",
                                "env": [
                                    {"name": "GOOGLE_CLOUD_PROJECT", "value": "arctic-welder-517806-b8"},
                                    {"name": "API_SECRET", "valueSource": {"secretKeyRef": {"secret": "s1"}}},
                                ],
                            }
                        ],
                    },
                },
            ]
        if "cloudfunctions.googleapis.com" in url:
            return [
                {
                    "name": "projects/arctic-welder-517806-b8/locations/asia-south1/functions/fn-gemini-triage",
                    "serviceConfig": {
                        "serviceAccountEmail": "",
                        "environmentVariables": {"GOOGLE_GENAI_USE_VERTEXAI": "true"},
                    },
                }
            ]
        if "artifactregistry.googleapis.com" in url and url.endswith("/repositories"):
            return [
                {
                    "name": "projects/arctic-welder-517806-b8/locations/asia-south1/repositories/ml-apps",
                    "format": "DOCKER",
                }
            ]
        if "dockerImages" in url:
            return [
                {
                    "name": "projects/p/locations/asia-south1/repositories/ml-apps/dockerImages/langchain-agent@sha256:abc",
                    "uri": "asia-south1-docker.pkg.dev/p/ml-apps/langchain-agent:latest",
                    "tags": ["google-genai", "langchain"],
                }
            ]
        return []

    def fake_get_json(url: str, _tok: str, **_kw):
        if "run-shadow-groq-bot:getIamPolicy" in url:
            return {"bindings": [{"role": "roles/run.invoker", "members": ["allUsers"]}]}
        return {"bindings": [{"role": "roles/run.invoker", "members": ["serviceAccount:caller@p.iam.gserviceaccount.com"]}]}

    monkeypatch.setattr(serverless, "gcp_get_paginated", fake_paginated)
    monkeypatch.setattr(serverless, "gcp_get_json", fake_get_json)

    out = serverless.collect_serverless(_cfg(), "tok", regions=["asia-south1"])
    shadow = next(s for s in out["cloud_run_services"] if s["name"] == "run-shadow-groq-bot")
    gemini = next(s for s in out["cloud_run_services"] if s["name"] == "run-gemini-support-agent")
    assert shadow["is_default_compute_sa"] is True
    assert shadow["allow_unauthenticated"] is True
    assert shadow["inline_secret_env_names"] == ["GROQ_API_KEY"]
    assert shadow["has_cloud_trace_env"] is False
    assert gemini["is_default_compute_sa"] is False
    assert gemini["allow_unauthenticated"] is False
    assert gemini["secret_ref_env_names"] == ["API_SECRET"]
    assert gemini["has_cloud_trace_env"] is True
    assert len(out["cloud_functions"]) == 1
    assert out["cloud_functions"][0]["is_default_compute_sa"] is True
    assert "langchain" in out["artifact_registries"][0]["ai_package_hints"]
    assert "google-genai" in out["artifact_registries"][0]["ai_package_hints"]


def test_collect_network_posture_and_logs_miner(monkeypatch):
    monkeypatch.setattr(network, "_resolve_ai_edge_ips", lambda: {"104.18.10.20": ["api.groq.com"]})

    def fake_net_paginated(url: str, _tok: str, *, list_key: str, **_kw):
        if url.endswith("/global/networks"):
            return [{"name": "vpc-aispm", "routingConfig": {"routingMode": "REGIONAL"}}]
        if url.endswith("/global/firewalls"):
            return [{"name": "allow-ai-egress", "direction": "EGRESS", "destinationRanges": ["0.0.0.0/0"], "allowed": [{"IPProtocol": "tcp", "ports": ["443"]}], "logConfig": {"enable": True}}]
        if url.endswith("/policies"):
            return [{"name": "dns-ai-log", "enableLogging": True, "networks": [{"networkUrl": ".../vpc-aispm"}]}]
        return []

    def fake_net_json(url: str, _tok: str, **_kw):
        if "aggregated/subnetworks" in url:
            return {"items": {"regions/asia-south1": {"subnetworks": [{"name": "snet-ai", "enableFlowLogs": True, "ipCidrRange": "10.10.0.0/24"}]}}}
        if "aggregated/routers" in url:
            return {"items": {}}
        if "aggregated/forwardingRules" in url:
            return {"items": {}}
        return {}

    def fake_net_post_paginated(url: str, _tok: str, *, body=None, **_kw):
        filt = (body or {}).get("filter", "")
        if "vpc_flows" in filt:
            return [
                {
                    "timestamp": "2026-12-15T10:00:00Z",
                    "jsonPayload": {
                        "connection": {"src_ip": "10.10.0.5", "dest_ip": "104.18.10.20", "dest_port": 443},
                        "bytes_sent": 1024,
                    },
                }
            ]
        if "dns_queries" in filt:
            return [
                {
                    "timestamp": "2026-12-15T10:01:00Z",
                    "jsonPayload": {"queryName": "api.groq.com.", "queryType": "A", "responseCode": "NOERROR"},
                }
            ]
        return []

    monkeypatch.setattr(network, "gcp_get_paginated", fake_net_paginated)
    monkeypatch.setattr(network, "gcp_get_json", fake_net_json)
    monkeypatch.setattr(network, "gcp_post_paginated", fake_net_post_paginated)

    net_out = network.collect_network_posture(_cfg(), "tok")
    assert len(net_out["vpcs"]) == 1
    assert len(net_out["flow_logs_enabled_subnets"]) == 1
    assert net_out["firewall_rules"][0]["is_open_egress"] is True
    assert net_out["vpc_flow_events"][0]["is_external_ai"] is True
    assert net_out["dns_query_events"][0]["query_name"] == "api.groq.com"
    assert net_out["component_states"]["vpc_flow_logs"]["state"] == "active"
    assert net_out["component_states"]["cloud_dns_logs"]["state"] == "active"
    assert net_out["component_states"]["cloud_nat"]["state"] == "not_deployed"
    assert net_out["component_states"]["private_service_connect"]["state"] == "not_deployed"

    # Logs miner
    now_iso = datetime.now(timezone.utc).isoformat()
    policy_cache = {
        "arctic-welder-517806-b8": {
            "auditConfigs": [
                {"service": "aiplatform.googleapis.com", "auditLogConfigs": [{"logType": "DATA_READ"}]}
            ]
        }
    }

    def fake_logs_post(url: str, _tok: str, *, body=None, **_kw):
        filt = (body or {}).get("filter", "")
        if "cloudaudit.googleapis.com" in filt:
            return [
                {
                    "timestamp": now_iso,
                    "logName": "projects/p/logs/cloudaudit.googleapis.com%2Fdata_access",
                    "protoPayload": {
                        "serviceName": "aiplatform.googleapis.com",
                        "methodName": "google.cloud.aiplatform.v1.PredictionService.GenerateContent",
                        "authenticationInfo": {"principalEmail": "sa-gemini@p.iam.gserviceaccount.com"},
                        "resourceName": "projects/p/locations/asia-south1/publishers/google/models/gemini-2.5-flash",
                    },
                }
            ]
        return [
            {
                "timestamp": now_iso,
                "resource": {"labels": {"service_name": "run-shadow-groq-bot"}},
                "textPayload": 'NETFLOW_EGRESS {"workload":"run-shadow-groq-bot","tls_sni":"api.groq.com","dst_port":443,"cloud_trace_enabled":false}',
            }
        ]

    def fake_traces_get(url: str, _tok: str, **_kw):
        return [
            {
                "traceId": "trace-abc-123",
                "spans": [
                    {
                        "name": "invoke_agent",
                        "startTime": "2026-12-15T10:00:00Z",
                        "endTime": "2026-12-15T10:00:01Z",
                        "labels": {
                            "service.name": "run-gemini-support-agent",
                            "gen_ai.operation.name": "invoke_agent",
                            "gen_ai.request.model": "gemini-2.5-flash",
                            "gen_ai.usage.input_tokens": "120",
                            "gen_ai.usage.output_tokens": "45",
                        },
                    }
                ],
            }
        ]

    monkeypatch.setattr(logs_miner, "gcp_post_paginated", fake_logs_post)
    monkeypatch.setattr(logs_miner, "gcp_get_paginated", fake_traces_get)

    logs_out = logs_miner.collect_logs_and_traces(_cfg(), "tok", iam_policy_by_project=policy_cache)
    assert logs_out["data_access_logging_enabled"]["aiplatform.googleapis.com"] is True
    assert logs_out["data_access_logging_enabled"]["discoveryengine.googleapis.com"] is False
    assert len(logs_out["audit_events"]) == 1
    assert "run-gemini-support-agent" in logs_out["otel_traces_by_workload"]
    assert logs_out["egress_by_workload"]["run-shadow-groq-bot"][0]["is_external_ai"] is True
    assert logs_out["egress_by_workload"]["run-shadow-groq-bot"][0]["is_uninstrumented_shadow"] is True


def test_discover_gcp_isolates_failing_collectors(monkeypatch):
    monkeypatch.setattr(gcp_pkg, "build_gcp_credentials", lambda _cfg: (object(), ""))
    monkeypatch.setattr(gcp_pkg, "get_gcp_access_token", lambda _creds: "tok")
    monkeypatch.setattr(
        gcp_pkg,
        "verify_gcp_reader_access",
        lambda _cfg, **_kw: {
            "cloud": "gcp",
            "auth_mode": "wif_entra",
            "is_least_privilege_reader": True,
            "zero_write_permissions_verified": True,
            "errors": [],
        },
    )
    monkeypatch.setattr(
        gcp_pkg,
        "collect_asset_inventory",
        lambda _cfg, _tok: (_ for _ in ()).throw(RuntimeError("cai transient failure")),
    )
    monkeypatch.setattr(
        gcp_pkg,
        "collect_logs_and_traces",
        lambda _cfg, _tok, **_kw: {
            "audit_events": [],
            "data_access_logging_enabled": {"aiplatform.googleapis.com": True},
            "otel_traces_by_workload": {},
            "egress_by_workload": {},
            "console_ai_hits": {},
            "collector_errors": [],
        },
    )
    monkeypatch.setattr(
        gcp_pkg,
        "collect_vertex_ai",
        lambda _cfg, _tok, **_kw: {
            "models": [{"name": "m1"}],
            "endpoints": [],
            "deployments": [],
            "jobs_and_pipelines": [],
            "reasoning_engines": [],
            "collector_errors": [],
        },
    )
    monkeypatch.setattr(
        gcp_pkg,
        "collect_discovery_engine",
        lambda _cfg, _tok, **_kw: {
            "engines": [],
            "assistants": [],
            "agents": [],
            "data_stores": [],
            "usage_audit_logging_enabled": False,
            "collector_errors": [],
        },
    )
    monkeypatch.setattr(
        gcp_pkg,
        "collect_artifact_analysis",
        lambda _cfg, _tok, **_kw: {
            "status": "empty",
            "occurrences_count": 0,
            "vulnerable_images_count": 0,
            "critical_total": 0,
            "high_total": 0,
            "images": {},
            "vulnerable_images": [],
            "note": "empty",
            "collector_errors": [],
        },
    )
    monkeypatch.setattr(
        gcp_pkg,
        "collect_gcp_billing",
        lambda _cfg, _tok: {
            "status": "billing_info_only",
            "projects": [],
            "bq_export_status": "not_configured",
            "currency": "USD",
            "total_cost_30d": None,
            "by_service": [],
            "by_resource": {},
            "note": "ok",
            "collector_errors": [],
        },
    )
    monkeypatch.setattr(
        gcp_pkg,
        "collect_serverless",
        lambda _cfg, _tok, **_kw: {
            "cloud_run_services": [],
            "cloud_functions": [],
            "artifact_registries": [],
            "collector_errors": [],
        },
    )
    monkeypatch.setattr(
        gcp_pkg,
        "collect_network_posture",
        lambda _cfg, _tok, **_kw: {
            "vpcs": [],
            "firewall_rules": [],
            "cloud_nats": [],
            "psc_endpoints": [],
            "flow_logs_enabled_subnets": [],
            "dns_policies": [],
            "vpc_flow_events": [],
            "dns_query_events": [],
            "component_states": {},
            "collector_errors": [],
        },
    )

    result = gcp_pkg.discover_gcp(_cfg())
    assert result["cloud"] == "gcp"
    assert result["vertex"]["models"] == [{"name": "m1"}]
    assert result["org_policies"]["status"] == "unavailable"
    assert result["gke_clusters"] == []
    assert result["artifact_analysis"]["status"] == "empty"
    assert result["billing"]["status"] == "billing_info_only"
    assert any(err["collector"] == "gcp.asset_inventory" for err in result["collector_errors"])


def test_discover_gcp_handles_auth_failure_cleanly(monkeypatch):
    monkeypatch.setattr(
        gcp_pkg,
        "build_gcp_credentials",
        lambda _cfg: (_ for _ in ()).throw(ValueError("missing WIF audience")),
    )
    result = gcp_pkg.discover_gcp(_cfg(wif_audience=""))
    assert result["cloud"] == "gcp"
    assert result["auth"]["is_least_privilege_reader"] is False
    assert result["scc_status"]["status"] == "not_accessible"
    assert result["gke_clusters"] == []
    assert result["artifact_analysis"]["status"] == "rbac_or_api_required"
    assert result["billing"]["status"] == "rbac_or_api_required"
    assert any(err["collector"] == "gcp.auth" for err in result["collector_errors"])
