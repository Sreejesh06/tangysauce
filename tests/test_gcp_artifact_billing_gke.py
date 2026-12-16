"""Offline tests for GCP Artifact Analysis, Billing/BigQuery, GKE CAI clusters, and image CVE matching."""

from __future__ import annotations

from types import SimpleNamespace

from collectors.gcp import artifact_analysis, asset_inventory, billing, serverless
from collectors.gcp.auth import GcpRestError


def _cfg(**overrides) -> SimpleNamespace:
    base = {
        "project_ids": ("sample-gcp-project",),
        "org_id": "",
        "wif_audience": "//iam.googleapis.com/projects/123456/locations/global/workloadIdentityPools/p/providers/e",
        "reader_sa": "sa-aispm-reader@sample-gcp-project.iam.gserviceaccount.com",
        "auth_mode": "wif_entra",
        "tenant_id": "00000000-0000-0000-0000-000000000001",
        "client_id": "00000000-0000-0000-0000-000000000002",
        "client_secret": "test-placeholder-secret",
        "regions": ("asia-south1",),
    }
    base.update(overrides)
    return SimpleNamespace(**base)


def test_collect_artifact_analysis_groups_cves_and_ai_packages(monkeypatch):
    image_uri = "https://asia-south1-docker.pkg.dev/sample-gcp-project/ml-apps/agent@sha256:deadbeef"

    def fake_get_paginated(url: str, _token: str, *, list_key: str, **_kw):
        assert "/occurrences" in url
        assert list_key == "occurrences"
        return [
            {
                "kind": "VULNERABILITY",
                "noteName": "projects/goog-vulnz/notes/CVE-2025-0001",
                "resourceUri": image_uri,
                "vulnerability": {
                    "effectiveSeverity": "CRITICAL",
                    "packageIssue": [
                        {
                            "affectedPackage": "openssl",
                            "fixedVersion": {"name": "3.0.15", "kind": "NORMAL"},
                        }
                    ],
                },
            },
            {
                "kind": "VULNERABILITY",
                "noteName": "projects/goog-vulnz/notes/CVE-2025-0002",
                "resourceUri": image_uri,
                "vulnerability": {
                    "effectiveSeverity": "HIGH",
                    "packageIssue": [
                        {
                            "affectedPackage": "langchain",
                            "fixedVersion": {"kind": "MAXIMUM"},
                        }
                    ],
                },
            },
            {
                "kind": "PACKAGE",
                "resourceUri": image_uri,
                "package": {"name": "google-genai"},
            },
        ]

    monkeypatch.setattr(artifact_analysis, "gcp_get_paginated", fake_get_paginated)
    out = artifact_analysis.collect_artifact_analysis(_cfg(), "tok")

    assert out["status"] == "collected"
    assert out["occurrences_count"] == 3
    assert out["vulnerable_images_count"] == 1
    assert out["critical_total"] == 1
    assert out["high_total"] == 1
    norm_key = "asia-south1-docker.pkg.dev/sample-gcp-project/ml-apps/agent@sha256:deadbeef"
    summary = out["images"][norm_key]
    assert summary["canonical_uri"] == "asia-south1-docker.pkg.dev/sample-gcp-project/ml-apps/agent"
    assert summary["fix_available_count"] == 1
    assert summary["top_cves"] == ["CVE-2025-0001", "CVE-2025-0002"]
    assert "google-genai" in summary["ai_packages"]
    assert "langchain" in summary["ai_packages"]


def test_collect_artifact_analysis_handles_rbac_or_disabled_api(monkeypatch):
    monkeypatch.setattr(
        artifact_analysis,
        "gcp_get_paginated",
        lambda *_a, **_kw: (_ for _ in ()).throw(GcpRestError("HTTP 403 permission denied", status_code=403)),
    )
    out = artifact_analysis.collect_artifact_analysis(_cfg(), "tok")
    assert out["status"] == "rbac_or_api_required"
    assert out["occurrences_count"] == 0
    assert out["collector_errors"] == []


def test_collect_gcp_billing_masks_account_and_queries_bq_export(monkeypatch):
    monkeypatch.setenv("GCP_BILLING_BQ_TABLE", "sample-gcp-project.billing_ds.gcp_billing_export_v1_012345")
    monkeypatch.setattr(
        billing,
        "gcp_get_json",
        lambda url, _tok, **_kw: {
            "name": "projects/sample-gcp-project/billingInfo",
            "projectId": "sample-gcp-project",
            "billingAccountName": "billingAccounts/000000-111111-AA99ZZ",
            "billingEnabled": True,
        },
    )
    monkeypatch.setattr(
        billing,
        "gcp_post_json",
        lambda url, _tok, *, body=None, **_kw: {
            "schema": {
                "fields": [
                    {"name": "service_description", "type": "STRING"},
                    {"name": "resource_id", "type": "STRING"},
                    {"name": "cost_30d", "type": "FLOAT"},
                    {"name": "currency", "type": "STRING"},
                ]
            },
            "rows": [
                {
                    "f": [
                        {"v": "Vertex AI"},
                        {"v": "projects/sample-gcp-project/locations/us-central1/endpoints/ep1"},
                        {"v": "12.45"},
                        {"v": "USD"},
                    ]
                },
                {
                    "f": [
                        {"v": "Cloud Run"},
                        {"v": "projects/sample-gcp-project/locations/asia-south1/services/run-gemini"},
                        {"v": "3.55"},
                        {"v": "USD"},
                    ]
                },
            ],
        },
    )

    out = billing.collect_gcp_billing(_cfg(), "tok")
    assert out["status"] == "collected"
    assert out["bq_export_status"] == "collected"
    assert out["projects"][0]["billing_enabled"] is True
    assert out["projects"][0]["billing_account_ref"] == "billingAccounts/****99ZZ"
    assert "000000-111111" not in out["projects"][0]["billing_account_ref"]
    assert out["total_cost_30d"] == 16.0
    assert out["by_service"][0]["service"] == "Vertex AI"
    assert (
        out["by_resource"]["projects/sample-gcp-project/locations/asia-south1/services/run-gemini"]["cost_30d"]
        == 3.55
    )


def test_collect_gcp_billing_handles_invalid_bq_table_and_403(monkeypatch):
    monkeypatch.setenv("GCP_BILLING_BQ_TABLE", "bad; DROP TABLE users;")
    monkeypatch.setattr(
        billing,
        "gcp_get_json",
        lambda *_a, **_kw: (_ for _ in ()).throw(GcpRestError("HTTP 403", status_code=403)),
    )
    out = billing.collect_gcp_billing(_cfg(), "tok")
    assert out["status"] == "rbac_or_api_required"
    assert out["bq_export_status"] == "invalid_config"
    assert out["total_cost_30d"] is None


def test_asset_inventory_extracts_gke_clusters_with_rbac_boundary(monkeypatch):
    def fake_get_paginated(url: str, _tok: str, **_kw):
        if ":searchAllResources" in url:
            return [
                {
                    "name": "//container.googleapis.com/projects/sample-gcp-project/locations/asia-south1/clusters/gke-ai",
                    "assetType": "container.googleapis.com/Cluster",
                    "location": "asia-south1",
                    "labels": {"env": "test"},
                    "state": "RUNNING",
                }
            ]
        return []

    monkeypatch.setattr(asset_inventory, "gcp_get_paginated", fake_get_paginated)
    monkeypatch.setattr(
        asset_inventory,
        "gcp_get_json",
        lambda *_a, **_kw: (_ for _ in ()).throw(GcpRestError("HTTP 404", status_code=404)),
    )

    out = asset_inventory.collect_asset_inventory(_cfg(), "tok")
    assert len(out["gke_clusters"]) == 1
    cluster = out["gke_clusters"][0]
    assert cluster["name"] == "gke-ai"
    assert cluster["pod_inspection_status"] == "requires_kubernetes_rbac"
    assert "Kubernetes RBAC" in cluster["note"]


def test_serverless_matches_image_vulnerabilities_across_tag_and_digest(monkeypatch):
    aa_summary = {
        "images": {
            "asia-south1-docker.pkg.dev/sample-gcp-project/ml-apps/agent@sha256:deadbeef": {
                "uri": "asia-south1-docker.pkg.dev/sample-gcp-project/ml-apps/agent@sha256:deadbeef",
                "canonical_uri": "asia-south1-docker.pkg.dev/sample-gcp-project/ml-apps/agent",
                "critical_count": 2,
                "high_count": 3,
                "total_vulnerabilities": 5,
                "top_cves": ["CVE-2025-0001"],
            }
        }
    }

    def fake_paginated(url: str, _tok: str, **_kw):
        if "run.googleapis.com" in url and "/locations/-/" in url:
            return [
                {
                    "name": "projects/sample-gcp-project/locations/asia-south1/services/run-agent",
                    "template": {
                        "serviceAccount": "sa-agent@sample-gcp-project.iam.gserviceaccount.com",
                        "containers": [
                            {
                                "image": "asia-south1-docker.pkg.dev/sample-gcp-project/ml-apps/agent:v1",
                                "env": [],
                            }
                        ],
                    },
                }
            ]
        return []

    monkeypatch.setattr(serverless, "gcp_get_paginated", fake_paginated)
    monkeypatch.setattr(serverless, "gcp_get_json", lambda *_a, **_kw: {"bindings": []})

    out = serverless.collect_serverless(_cfg(), "tok", regions=["asia-south1"], artifact_analysis=aa_summary)
    svc = out["cloud_run_services"][0]
    assert svc["image_vulnerabilities"]["critical_count"] == 2
    assert svc["image_vulnerabilities"]["top_cves"] == ["CVE-2025-0001"]
