"""IaC-to-live security posture drift evaluator.

Compares explicitly declared hardened controls in a parsed IaC declaration
(`declaration["security_posture"]`) against positive live configuration
evidence on a `DiscoveredWorkload`. Drift is emitted ONLY when:
1. IaC explicitly asserted a hardened control (`declared is True`), AND
2. Live workload evidence positively shows the control is weakened (`live is False`).

Omitted IaC attributes and unknown (`None`) live state never emit drift.
"""

from __future__ import annotations

from typing import Any

_CONTROL_SEVERITY: dict[str, str] = {
    "local_auth_disabled": "high",
    "public_network_access_disabled": "high",
    "guardrail_attached": "high",
    "network_isolated": "medium",
    "cmk_encrypted": "medium",
}

_CONTROL_LABELS: dict[str, str] = {
    "local_auth_disabled": "local authentication disabled",
    "public_network_access_disabled": "public network access disabled",
    "guardrail_attached": "guardrail / safety policy attached",
    "network_isolated": "network isolation configured",
    "cmk_encrypted": "customer-managed key (CMK/KMS) encryption enabled",
}


def _extract_resource_meta(raw: dict[str, Any]) -> dict[str, Any]:
    """Return the primary cloud resource metadata dict from `raw_evidence`.

    Mirrors the exact keys written by the Azure, AWS, and GCP correlators and
    read by `cloud_adapters/*/resource_meta`.
    """
    for key in (
        "arm_account",
        "arm_compute",
        "arm_ml_workspace",
        "arm_ml_endpoint",
        "power_platform_agent",
        "aws_resource",
        "gcp_resource",
    ):
        candidate = raw.get(key)
        if isinstance(candidate, dict) and candidate:
            return candidate
    return {}


def _wl_get(workload: Any, key: str, default: Any = None) -> Any:
    if isinstance(workload, dict):
        return workload.get(key, default)
    return getattr(workload, key, default)


def _live_local_auth_disabled(workload: Any, meta: dict[str, Any]) -> bool | None:
    local_auth_enabled = _wl_get(workload, "local_auth_enabled", None)
    if isinstance(local_auth_enabled, bool):
        return not local_auth_enabled
    disable_local_auth = meta.get("disable_local_auth")
    if isinstance(disable_local_auth, bool):
        return disable_local_auth
    return None


def _live_public_network_access_disabled(meta: dict[str, Any]) -> bool | None:
    # Azure ARM: arm_account / arm_ml_workspace / arm_ml_endpoint / search / apim / acr
    pub_net = meta.get("public_network_access")
    if isinstance(pub_net, str):
        low = pub_net.strip().lower()
        if low == "disabled":
            return True
        if low == "enabled":
            return False

    # AWS SageMaker notebook instance
    direct_inet = meta.get("direct_internet_access")
    if isinstance(direct_inet, str):
        low = direct_inet.strip().lower()
        if low == "disabled":
            return True
        if low == "enabled":
            return False

    # AWS SageMaker Studio domain
    app_net = meta.get("app_network_access")
    if isinstance(app_net, str):
        low = app_net.strip().lower()
        if low == "vpconly":
            return True
        if low == "publicinternetonly":
            return False

    internet_exposed = meta.get("internet_exposed")
    if isinstance(internet_exposed, bool):
        return not internet_exposed

    # AWS EKS cluster
    endpoint_public = meta.get("endpoint_public_access")
    if isinstance(endpoint_public, bool):
        return not endpoint_public

    # GCP Cloud Run v2 / Cloud Functions & Azure compute
    if meta.get("public_unauthenticated_exposure") is True:
        return False

    ingress_ext = meta.get("ingress_external")
    if isinstance(ingress_ext, bool):
        return not ingress_ext

    # GCP Cloud Run ingress enum
    ingress = meta.get("ingress")
    if isinstance(ingress, str):
        up = ingress.strip().upper()
        if up in ("INGRESS_TRAFFIC_INTERNAL_ONLY", "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER"):
            return True
        if up == "INGRESS_TRAFFIC_ALL":
            return False

    return None


def _live_guardrail_attached(meta: dict[str, Any]) -> bool | None:
    # AWS Bedrock Agent (`aws_discovery.py`)
    has_guardrail = meta.get("has_guardrail")
    if isinstance(has_guardrail, bool):
        return has_guardrail
    if "guardrail_id" in meta and meta["guardrail_id"] is not None:
        return bool(str(meta["guardrail_id"]).strip())

    # Azure Cognitive Services (`arm_discovery.py`)
    if "rai_policies" in meta and isinstance(meta["rai_policies"], list):
        return bool(meta["rai_policies"])

    # GCP Model Armor (`gcp_correlator.py`)
    if (
        "model_armor_templates" in meta
        or "model_armor_floor_settings" in meta
        or "model_armor_template" in meta
    ):
        return bool(
            meta.get("model_armor_templates")
            or meta.get("model_armor_floor_settings")
            or meta.get("model_armor_template")
        )

    return None


def _live_network_isolated(meta: dict[str, Any]) -> bool | None:
    # Azure AKS / GCP GKE
    private_cluster = meta.get("private_cluster")
    if isinstance(private_cluster, bool):
        return private_cluster

    # GCP Vertex AI Reasoning Engine / Endpoint
    private_access = meta.get("private_access_enabled")
    if isinstance(private_access, bool):
        return private_access

    psc_enabled = meta.get("psc_enabled")
    if isinstance(psc_enabled, bool):
        return psc_enabled

    # Azure Private Endpoint connections
    if "private_endpoint_connections" in meta and isinstance(meta["private_endpoint_connections"], list):
        if meta["private_endpoint_connections"]:
            return True
        if str(meta.get("vnet_subnet_id") or "").strip():
            return True
        pub_net = str(meta.get("public_network_access") or "").strip().lower()
        if pub_net == "enabled":
            return False
        return None

    # AWS ECS / Lambda / Bedrock / SageMaker
    if "subnet_ids" in meta and isinstance(meta["subnet_ids"], list):
        return bool(meta["subnet_ids"])

    # AWS / GCP / Azure subnet or VPC placement
    for key in ("vpc_subnet_id", "vpc_id", "network"):
        if key in meta and meta[key] is not None:
            return bool(str(meta[key]).strip())

    return None


def _live_cmk_encrypted(meta: dict[str, Any]) -> bool | None:
    # AWS SageMaker endpoint / notebook / domain (`aws_discovery.py`)
    encrypted = meta.get("encrypted")
    if isinstance(encrypted, bool):
        return encrypted
    for key in ("kms_key_id", "kms_key_name", "kms_key_arn", "customer_encryption_key_arn"):
        if key in meta and meta[key] is not None:
            return bool(str(meta[key]).strip())
    enc_src = meta.get("encryption_key_source")
    if isinstance(enc_src, str) and enc_src.strip():
        low = enc_src.strip().lower()
        if "keyvault" in low or "customermanaged" in low:
            return True
        if "microsoft." in low:
            return False
    return None


def _live_control_state(control: str, workload: Any, meta: dict[str, Any]) -> bool | None:
    if control == "local_auth_disabled":
        return _live_local_auth_disabled(workload, meta)
    if control == "public_network_access_disabled":
        return _live_public_network_access_disabled(meta)
    if control == "guardrail_attached":
        return _live_guardrail_attached(meta)
    if control == "network_isolated":
        return _live_network_isolated(meta)
    if control == "cmk_encrypted":
        return _live_cmk_encrypted(meta)
    return None


def evaluate_iac_drift(workload: Any, declaration: dict[str, Any]) -> list[dict[str, Any]]:
    """Return security posture drift items where hardened IaC assertions contradict live state."""
    if workload is None or not isinstance(declaration, dict):
        return []
    posture = declaration.get("security_posture")
    if not isinstance(posture, dict) or not posture:
        return []

    raw_evidence = _wl_get(workload, "raw_evidence", None)
    raw = raw_evidence if isinstance(raw_evidence, dict) else {}
    meta = _extract_resource_meta(raw)
    iac_file = str(declaration.get("file_path") or "")
    iac_line = declaration.get("line")
    wl_name = str(_wl_get(workload, "name", "") or "workload")

    drifts: list[dict[str, Any]] = []
    for control, declared in posture.items():
        if declared is not True or control not in _CONTROL_SEVERITY:
            continue
        live = _live_control_state(control, workload, meta)
        if live is False:
            label = _CONTROL_LABELS.get(control, control)
            drifts.append(
                {
                    "control": control,
                    "declared": True,
                    "live": False,
                    "severity": _CONTROL_SEVERITY[control],
                    "iac_file": iac_file,
                    "iac_line": iac_line,
                    "summary": f"{wl_name}: IaC declares {label}, but live configuration shows it is not enforced.",
                }
            )
    return drifts
