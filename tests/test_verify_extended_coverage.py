"""Extended coverage checks in scripts/verify_azure_realtime.py (offline)."""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("verify_azure_realtime", ROOT / "scripts" / "verify_azure_realtime.py")
verify = importlib.util.module_from_spec(_spec)
assert _spec.loader is not None
_spec.loader.exec_module(verify)

VNET = "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/vnet-aispm-coverage"


def _lab_arm() -> dict:
    return {
        "compute_apps": [{"name": "vm-aispm", "type": "microsoft.compute/virtualmachines", "principal_id": "p1"}],
        "ml_registries": [{"name": "mlreg-aispm", "public_network_access": "Enabled"}],
        "data_stores": [{"name": "cosmos-aispm", "store_type": "cosmosdb", "local_auth_disabled": True,
                         "public_network_access": "Disabled"}],
        "dns_resolvers": [{"name": "dnspr-aispm", "vnet_id": VNET}],
        "aks_clusters": [{"name": "aks-aispm", "kubernetes_version": "1.33.5", "oidc_issuer_enabled": True,
                          "workload_identity_enabled": True, "private_cluster": False}],
        "application_gateways": [{"name": "agw-aispm", "sku": "Standard_v2", "http_listeners_count": 1,
                                  "waf_enabled": False}],
        "azure_firewalls": [{"name": "afw-aispm", "sku": "Basic", "threat_intel_mode": "Alert",
                             "firewall_policy_id": "/subscriptions/s/.../afwp-aispm"}],
    }


def test_no_groups_adds_no_checks():
    assert verify.extended_coverage_checks(_lab_arm(), set()) == []


def test_all_groups_pass_on_matching_lab():
    checks = verify.extended_coverage_checks(_lab_arm(), set(verify.EXTENDED_GROUPS))
    assert [c["check"] for c in checks] == [
        "ext_virtual_machine", "ext_aml_registry", "ext_cosmos_db", "ext_dns_resolver",
        "ext_aks_cluster", "ext_application_gateway", "ext_azure_firewall",
    ]
    assert all(c["passed"] for c in checks), [c for c in checks if not c["passed"]]


@pytest.mark.parametrize(
    ("key", "patch", "failing"),
    [
        ("data_stores", {"local_auth_disabled": False}, "ext_cosmos_db"),
        ("aks_clusters", {"workload_identity_enabled": False}, "ext_aks_cluster"),
        ("application_gateways", {"waf_enabled": True}, "ext_application_gateway"),
        ("azure_firewalls", {"firewall_policy_id": ""}, "ext_azure_firewall"),
    ],
)
def test_field_mismatch_fails_only_that_check(key, patch, failing):
    arm = _lab_arm()
    arm[key][0].update(patch)
    checks = {c["check"]: c["passed"] for c in verify.extended_coverage_checks(arm, set(verify.EXTENDED_GROUPS))}
    assert checks.pop(failing) is False
    assert all(checks.values())


def test_missing_resource_fails_without_raising():
    checks = verify.extended_coverage_checks({}, {"firewall"})
    assert checks[0]["check"] == "ext_azure_firewall"
    assert checks[0]["passed"] is False
