"""
Azure quarantine plans and the gated ARM executor.

SEPARATION OF DUTIES: discovery uses the read-only `CONNECTOR_CLIENT_ID` Reader Service Principal.
Execution uses a DIFFERENT write identity (`AZURE_CONTROL_CLIENT_ID` / `AZURE_CONTROL_TENANT_ID` with
`AZURE_CONTROL_CLIENT_SECRET`, or federated workload identity via `azure-identity`'s `WorkloadIdentityCredential`)
that is strictly refused if it matches `CONNECTOR_CLIENT_ID`. Discovery code never imports this module.

A real (non-dry-run) action runs only when ALL gates hold:
  1. `AZURE_CONTROL_ENABLED=true` (config gate),
  2. dedicated write identity (`AZURE_CONTROL_CLIENT_ID` / `AZURE_CONTROL_TENANT_ID`) is configured and strictly
     differs from `CONNECTOR_CLIENT_ID`,
  3. `confirm_token` equals the sha256 plan fingerprint from a previous dry run,
  4. `dry_run=False` (`dry_run=True` is the default),
  5. destructive steps (`web_app.stop`) additionally require `allow_destructive=True`,
  6. target resource does NOT carry `aispm:protected=true`, verified live with a GET before any write.

Every planned step is a fully-specified ARM REST call with a pinned `api-version` query parameter. The executor
refuses any URL whose scheme/host is not `https://management.azure.com` or that lacks a valid `api-version`.

UNVERIFIED against a live subscription:
  - `container_app`: `PATCH properties.configuration.ingress.external=false` partial-merge behaviour without
    resending `targetPort` (Microsoft.App/containerApps@2024-03-01).
  - `ml_online_endpoint`: `PATCH properties.publicNetworkAccess=Disabled` partial update vs full PUT on
    `Microsoft.MachineLearningServices/workspaces/onlineEndpoints@2024-04-01`.
  - `web_app`: `PATCH properties.publicNetworkAccess=Disabled` on Function Apps hosted on Consumption plans.
Run a dry run, then validate against a throwaway resource before production use.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import re
from datetime import datetime, timezone
from typing import Any
from urllib.parse import parse_qs, urlparse

import httpx

from .generators import PROTECTED_TAG, TAG_KEY

log = logging.getLogger("aispm.control.azure")

ARM_BASE = "https://management.azure.com"
ARM_SCOPE = "https://management.azure.com/.default"
UTC_TS_PLACEHOLDER = "<utc-timestamp>"

API_VERSIONS: dict[str, str] = {
    "tags": "2021-04-01",
    "cognitive_services": "2024-10-01",
    "web": "2024-04-01",
    "container_apps": "2024-03-01",
    "machine_learning": "2024-04-01",
}

_UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\Z")
_RG = re.compile(r"^[A-Za-z0-9_-](?:[A-Za-z0-9._()-]{0,88}[A-Za-z0-9_()-])?\Z")
_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}\Z")
_WORKSPACE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{1,32}\Z")
_API_VERSION = re.compile(r"^\d{4}-\d{2}-\d{2}(?:-preview)?\Z")
_ISO_UTC = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z\Z")

_SUPPORTED = {
    "cognitive_services_account",
    "web_app",
    "container_app",
    "ml_online_endpoint",
}


class ControlRefused(Exception):
    """Raised when a control safety gate is not satisfied."""


def control_enabled() -> bool:
    return os.getenv("AZURE_CONTROL_ENABLED", "").strip().lower() in {"1", "true", "yes"}


def fingerprint(steps: list[dict[str, Any]]) -> str:
    return hashlib.sha256(json.dumps(steps, sort_keys=True, default=str).encode()).hexdigest()[:16]


def _safe_url(url: str) -> str:
    """Allow strictly `https://management.azure.com/subscriptions/...` with a pinned `api-version`."""
    p = urlparse(url)
    if (
        p.scheme != "https"
        or (p.hostname or "").lower() != "management.azure.com"
        or p.port not in (None, 443)
        or p.username is not None
        or p.password is not None
    ):
        raise ControlRefused("Refusing to call a non-management.azure.com URL.")
    if not p.path.startswith("/subscriptions/") or ".." in p.path or any(c.isspace() for c in url):
        raise ControlRefused("Refusing malformed ARM URL path.")
    versions = parse_qs(p.query).get("api-version") or []
    if len(versions) != 1 or not _API_VERSION.match(versions[0]):
        raise ControlRefused("Refusing ARM URL without a valid pinned api-version query parameter.")
    return url


def _validate_id(value: str, rx: re.Pattern[str], what: str) -> str:
    if not isinstance(value, str) or ".." in value or not rx.match(value):
        raise ValueError(f"Invalid {what}.")
    return value


def plan_quarantine(
    *,
    kind: str,
    subscription_id: str,
    resource_group: str,
    name: str,
    workspace_name: str = "",
    allow_destructive: bool = False,
    timestamp: str = "",
) -> dict[str, Any]:
    """Describe (never execute) the ARM REST steps for quarantining one Azure resource."""
    if kind not in _SUPPORTED:
        raise ValueError(f"Unsupported kind '{kind}'. Supported: {sorted(_SUPPORTED)}")
    _validate_id(subscription_id, _UUID, "subscription_id")
    _validate_id(resource_group, _RG, "resource_group")
    _validate_id(name, _NAME, "resource name")
    if timestamp:
        _validate_id(timestamp, _ISO_UTC, "timestamp (expected YYYY-MM-DDTHH:MM:SSZ)")
    ts_value = timestamp or UTC_TS_PLACEHOLDER

    base_rg = f"/subscriptions/{subscription_id}/resourceGroups/{resource_group}"
    if kind == "cognitive_services_account":
        scope = f"{base_rg}/providers/Microsoft.CognitiveServices/accounts/{name}"
        res_ver = API_VERSIONS["cognitive_services"]
    elif kind == "web_app":
        scope = f"{base_rg}/providers/Microsoft.Web/sites/{name}"
        res_ver = API_VERSIONS["web"]
    elif kind == "container_app":
        scope = f"{base_rg}/providers/Microsoft.App/containerApps/{name}"
        res_ver = API_VERSIONS["container_apps"]
    else:  # ml_online_endpoint
        if not workspace_name:
            raise ValueError("workspace_name is required for ml_online_endpoint.")
        _validate_id(workspace_name, _WORKSPACE, "workspace_name")
        scope = f"{base_rg}/providers/Microsoft.MachineLearningServices/workspaces/{workspace_name}/onlineEndpoints/{name}"
        res_ver = API_VERSIONS["machine_learning"]

    tags_url = f"{ARM_BASE}{scope}/providers/Microsoft.Resources/tags/default?api-version={API_VERSIONS['tags']}"
    res_url = f"{ARM_BASE}{scope}?api-version={res_ver}"

    steps: list[dict[str, Any]] = [
        {
            "op": "tags.merge_quarantine",
            "reversible": True,
            "method": "PATCH",
            "url": tags_url,
            "body": {"operation": "Merge", "properties": {"tags": {TAG_KEY: ts_value}}},
            "note": "Merges aispm:quarantine=<utc-timestamp> tag via ARM Tags API; existing tags are preserved.",
        }
    ]

    if kind == "cognitive_services_account":
        steps.append(
            {
                "op": "cognitive_services.disable_public_access",
                "reversible": True,
                "method": "PATCH",
                "url": res_url,
                "body": {"properties": {"publicNetworkAccess": "Disabled"}},
                "note": "Disables public network access; previous publicNetworkAccess value is recorded for rollback.",
            }
        )
    elif kind == "web_app":
        steps.append(
            {
                "op": "web_app.disable_public_access",
                "reversible": True,
                "method": "PATCH",
                "url": res_url,
                "body": {"properties": {"publicNetworkAccess": "Disabled"}},
                "note": "Disables public network access on the Web App / Function App; previous value is recorded for rollback.",
            }
        )
        if allow_destructive:
            steps.append(
                {
                    "op": "web_app.stop",
                    "reversible": True,
                    "destructive": True,
                    "method": "POST",
                    "url": f"{ARM_BASE}{scope}/stop?api-version={res_ver}",
                    "body": {},
                    "note": "DESTRUCTIVE: stops the Web App / Function App immediately (restart via POST /start).",
                }
            )
    elif kind == "container_app":
        steps.append(
            {
                "op": "container_app.disable_external_ingress",
                "reversible": True,
                "method": "PATCH",
                "url": res_url,
                "body": {"properties": {"configuration": {"ingress": {"external": False}}}},
                "note": "UNVERIFIED: restricts Container App ingress to internal-only (external=false); previous value recorded for rollback.",
            }
        )
    else:  # ml_online_endpoint
        steps.append(
            {
                "op": "ml_online_endpoint.disable_public_access",
                "reversible": True,
                "method": "PATCH",
                "url": res_url,
                "body": {"properties": {"publicNetworkAccess": "Disabled"}},
                "note": "UNVERIFIED: disables public network access on the Azure ML online endpoint; previous value recorded for rollback.",
            }
        )

    return {
        "kind": kind,
        "subscription_id": subscription_id,
        "resource_group": resource_group,
        "name": name,
        "workspace_name": workspace_name,
        "scope": scope,
        "steps": steps,
        "fingerprint": fingerprint(steps),
    }


def _write_token(cfg: Any = None) -> str:
    """Acquire an ARM token for the dedicated Azure control identity (never CONNECTOR_CLIENT_ID, never CLI fallback)."""
    from azure.identity import ClientSecretCredential, WorkloadIdentityCredential

    control_client_id = os.getenv("AZURE_CONTROL_CLIENT_ID", "").strip()
    control_tenant_id = os.getenv("AZURE_CONTROL_TENANT_ID", "").strip()
    control_secret = os.getenv("AZURE_CONTROL_CLIENT_SECRET", "").strip()
    token_file = (
        os.getenv("AZURE_CONTROL_FEDERATED_TOKEN_FILE", "").strip()
        or os.getenv("AZURE_FEDERATED_TOKEN_FILE", "").strip()
    )
    auth_mode = os.getenv("AZURE_CONTROL_AUTH_MODE", "").strip().lower()

    if not control_client_id or not control_tenant_id:
        raise ControlRefused(
            "AZURE_CONTROL_CLIENT_ID and AZURE_CONTROL_TENANT_ID must be set. "
            "Execution needs a dedicated write identity; the read-only connector identity is never used to write."
        )

    reader_ids = {
        str(getattr(cfg, "client_id", "") or "").strip().lower(),
        os.getenv("CONNECTOR_CLIENT_ID", "").strip().lower(),
    }
    reader_ids.discard("")
    if control_client_id.lower() in reader_ids:
        raise ControlRefused(
            "AZURE_CONTROL_CLIENT_ID must strictly differ from CONNECTOR_CLIENT_ID "
            "(the read-only discovery identity is never used to write)."
        )

    cred: Any
    if control_secret and auth_mode != "workload_identity":
        cred = ClientSecretCredential(
            tenant_id=control_tenant_id,
            client_id=control_client_id,
            client_secret=control_secret,
        )
    elif token_file or auth_mode == "workload_identity":
        if not token_file:
            raise ControlRefused(
                "Workload identity mode requires AZURE_CONTROL_FEDERATED_TOKEN_FILE or AZURE_FEDERATED_TOKEN_FILE."
            )
        cred = WorkloadIdentityCredential(
            tenant_id=control_tenant_id,
            client_id=control_client_id,
            token_file_path=token_file,
        )
    else:
        raise ControlRefused(
            "Configure AZURE_CONTROL_CLIENT_SECRET or workload identity "
            "(AZURE_CONTROL_FEDERATED_TOKEN_FILE / AZURE_FEDERATED_TOKEN_FILE) for the Azure control identity."
        )

    tok = cred.get_token(ARM_SCOPE)
    token_str = str(getattr(tok, "token", "") or "").strip()
    if not token_str:
        raise ControlRefused("Control identity returned an empty ARM access token.")
    return token_str


def _headers(token: str) -> dict[str, str]:
    return {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json",
        "Content-Type": "application/json",
    }


def _extract_target_url(plan: dict[str, Any]) -> str:
    """Derive and validate the resource GET URL from the fingerprinted plan steps."""
    steps = plan.get("steps") or []
    if not isinstance(steps, list) or not steps:
        raise ControlRefused("Plan contains no steps.")
    for s in steps:
        _safe_url(str(s.get("url") or ""))

    resource_step = next(
        (
            s
            for s in steps
            if "/providers/Microsoft.Resources/tags/default" not in str(s.get("url") or "")
            and not urlparse(str(s.get("url") or "")).path.endswith("/stop")
        ),
        None,
    )
    if resource_step is None:
        raise ControlRefused("Plan does not identify a target ARM resource step.")

    target_url = _safe_url(str(resource_step["url"]))
    target_path = urlparse(target_url).path.rstrip("/")
    for s in steps:
        step_path = urlparse(str(s["url"])).path.rstrip("/")
        if step_path != target_path and not step_path.startswith(f"{target_path}/"):
            raise ControlRefused("Plan steps target inconsistent ARM resource scopes.")
    return target_url


def _is_protected(tags: dict[str, Any]) -> bool:
    for k, v in tags.items():
        if str(k).strip().lower() == PROTECTED_TAG and str(v).strip().lower() == "true":
            return True
    return False


def _fetch_target_state(client: httpx.Client, target_url: str, token: str) -> dict[str, Any]:
    """Live GET before any write to inspect `aispm:protected=true` and record pre-change properties."""
    _safe_url(target_url)
    try:
        resp = client.get(target_url, headers=_headers(token))
        resp.raise_for_status()
        payload = resp.json()
    except Exception as exc:  # noqa: BLE001  fail closed if live protection check cannot complete
        raise ControlRefused(
            f"Live pre-write GET check failed ({type(exc).__name__}); refusing to modify target."
        ) from exc
    if not isinstance(payload, dict):
        raise ControlRefused("Unexpected non-object ARM response during live pre-write check.")
    raw_tags = payload.get("tags")
    tags: dict[str, Any] = raw_tags if isinstance(raw_tags, dict) else {}
    if _is_protected(tags):
        raise ControlRefused(f"Target carries {PROTECTED_TAG}=true; refusing to quarantine it.")
    return payload


def _build_rollback(
    step: dict[str, Any],
    *,
    current: dict[str, Any],
    applied_ts: str = "",
) -> dict[str, Any]:
    op = str(step.get("op") or "")
    url = str(step.get("url") or "")
    raw_props = current.get("properties")
    props: dict[str, Any] = raw_props if isinstance(raw_props, dict) else {}
    raw_tags = current.get("tags")
    tags: dict[str, Any] = raw_tags if isinstance(raw_tags, dict) else {}

    if op == "tags.merge_quarantine":
        prev_val = next((v for k, v in tags.items() if str(k).lower() == TAG_KEY), None)
        rollback_body = (
            {"operation": "Merge", "properties": {"tags": {TAG_KEY: prev_val}}}
            if prev_val is not None
            else {"operation": "Delete", "properties": {"tags": {TAG_KEY: applied_ts}}}
        )
        return {
            "method": "PATCH",
            "url": url,
            "body": rollback_body,
            "previous_value": prev_val,
            "applied_value": applied_ts,
            "previous_tags": sorted(str(k) for k in tags),
        }

    if op in (
        "cognitive_services.disable_public_access",
        "web_app.disable_public_access",
        "ml_online_endpoint.disable_public_access",
    ):
        prev_pna = props.get("publicNetworkAccess")
        return {
            "method": "PATCH",
            "url": url,
            "body": {"properties": {"publicNetworkAccess": prev_pna or "Enabled"}},
            "previous_public_network_access": prev_pna,
        }

    if op == "container_app.disable_external_ingress":
        raw_cfg = props.get("configuration")
        cfg_block: dict[str, Any] = raw_cfg if isinstance(raw_cfg, dict) else {}
        raw_ingress = cfg_block.get("ingress")
        ingress: dict[str, Any] = raw_ingress if isinstance(raw_ingress, dict) else {}
        prev_ext = ingress.get("external")
        return {
            "method": "PATCH",
            "url": url,
            "body": {
                "properties": {
                    "configuration": {
                        "ingress": {"external": True if prev_ext is None else bool(prev_ext)}
                    }
                }
            },
            "previous_external": prev_ext,
        }

    if op == "web_app.stop":
        p = urlparse(url)
        start_path = p.path[:-5] + "/start" if p.path.endswith("/stop") else f"{p.path}/start"
        start_url = f"{ARM_BASE}{start_path}?{p.query}"
        return {
            "method": "POST",
            "url": start_url,
            "body": {},
            "previous_state": props.get("state"),
        }

    return {"method": step.get("method"), "url": url}


def _run_step(
    client: httpx.Client,
    token: str,
    step: dict[str, Any],
    *,
    current: dict[str, Any],
) -> dict[str, Any]:
    url = _safe_url(str(step["url"]))
    method = str(step["method"]).upper()
    body = json.loads(json.dumps(step.get("body") or {}))
    applied_ts = ""

    if step.get("op") == "tags.merge_quarantine":
        tag_map = ((body.get("properties") or {}).get("tags") or {})
        raw_ts = tag_map.get(TAG_KEY)
        if raw_ts == UTC_TS_PLACEHOLDER or not raw_ts:
            applied_ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            body["properties"]["tags"][TAG_KEY] = applied_ts
        else:
            applied_ts = str(raw_ts)

    if method == "PATCH":
        resp = client.patch(url, headers=_headers(token), json=body)
    elif method == "POST":
        resp = client.post(url, headers=_headers(token), json=body)
    else:
        raise ControlRefused(f"Unsupported HTTP method '{method}'.")
    resp.raise_for_status()
    return {
        "status": "done",
        "http_status": resp.status_code,
        "rollback": _build_rollback(step, current=current, applied_ts=applied_ts),
    }


def execute_quarantine(
    cfg: Any,
    plan: dict[str, Any],
    *,
    confirm_token: str,
    dry_run: bool = True,
    allow_destructive: bool = False,
    token_provider: Any = None,
    http_client: httpx.Client | None = None,
    transport: httpx.BaseTransport | None = None,
) -> dict[str, Any]:
    """Run (or preview) a plan from `plan_quarantine`. Raises ControlRefused if any gate fails."""
    if not control_enabled():
        raise ControlRefused("Control execution is disabled (set AZURE_CONTROL_ENABLED=true).")
    steps = plan.get("steps")
    if not isinstance(steps, list) or not steps:
        raise ControlRefused("Plan contains no executable steps.")
    if fingerprint(steps) != plan.get("fingerprint"):
        raise ControlRefused("Plan was modified after it was generated.")
    target_url = _extract_target_url(plan)

    if dry_run:
        return {
            "dry_run": True,
            "fingerprint": plan["fingerprint"],
            "steps": [
                {
                    "op": s["op"],
                    "method": s["method"],
                    "url": s["url"],
                    "reversible": s["reversible"],
                    "destructive": bool(s.get("destructive", False)),
                    "status": "would_run",
                }
                for s in steps
            ],
            "next": "Re-submit with dry_run=false and confirm_token equal to this fingerprint.",
        }

    if not confirm_token:
        raise ControlRefused("confirm_token is required for non-dry-run execution.")
    if not hmac.compare_digest(str(confirm_token), str(plan["fingerprint"])):
        raise ControlRefused("confirm_token does not match the plan fingerprint from the dry run.")
    if any(s.get("destructive") for s in steps) and not allow_destructive:
        raise ControlRefused("Plan contains destructive steps; allow_destructive=true is required.")

    token = (token_provider or _write_token)(cfg)

    def _exec(client: httpx.Client) -> list[dict[str, Any]]:
        current = _fetch_target_state(client, target_url, token)
        results: list[dict[str, Any]] = []
        for s in steps:
            try:
                out = _run_step(client, token, s, current=current)
            except ControlRefused as exc:
                out = {"status": "refused", "error": str(exc)}
            except Exception as exc:  # noqa: BLE001  report step error without losing prior rollback info
                out = {"status": "failed", "error": type(exc).__name__}
            results.append({"op": s["op"], **out})
            log.warning(
                "azure-control %s %s %s -> %s",
                plan.get("kind"),
                plan.get("name"),
                s["op"],
                out.get("status"),
            )
            if out.get("status") == "refused":
                break
        return results

    if http_client is not None:
        results = _exec(http_client)
    else:
        with httpx.Client(timeout=20.0, transport=transport) as client:
            results = _exec(client)

    return {"dry_run": False, "fingerprint": plan["fingerprint"], "steps": results}
