"""
Opt-in Microsoft Purview DSPM for AI & AI Interaction Audit Collector (`connector/collectors/purview_ai.py`).

Gated behind `CONNECTOR_ENABLE_PURVIEW_AI=1` (off by default so Reader-only scans
make zero Microsoft Graph or Purview data-plane calls).

Read-only design and privacy invariants
---------------------------------------
* Strictly read-only discovery: `POST /v1.0/security/auditLog/queries` creates an
  ephemeral read-only audit log search job; it does NOT modify tenant configuration,
  policies, or resources.
* Strict field allowlisting: ONLY metadata flags, counts, plugin identifiers,
  sensitivity label GUIDs/names, and resource types are extracted. Message text,
  prompt/response bodies, and file/data contents (`Body`, `Content`, `Text`,
  `Prompt`, `Response`, etc.) are never stored or returned.
* Office 365 Management Activity API is intentionally skipped because enabling a
  content feed requires a write-like `POST .../subscriptions/start` call. Tenants
  that prefer subscription-based push ingestion can use the Office 365 Management
  Activity API outside strictly read-only discovery.

Collected surfaces (each error-isolated so 400/401/403/404/429/5xx never aborts a scan)
--------------------------------------------------------------------------------------
1. AI interaction audit (`AuditLogsQuery.Read.All`, async Graph v1.0):
   - Docs:
     https://learn.microsoft.com/en-us/graph/api/security-auditcoreroot-post-auditlogqueries?view=graph-rest-1.0
     https://learn.microsoft.com/en-us/graph/api/resources/security-auditlogquery?view=graph-rest-1.0
     https://learn.microsoft.com/en-us/purview/audit-copilot
   - `POST https://graph.microsoft.com/v1.0/security/auditLog/queries` over the last
     24 hours using `operationFilters` (`CopilotInteraction`, `AIAppInteraction`,
     `ConnectedAIAppInteraction`). Note that `recordTypeFilters` does not list these
     values. UNVERIFIED against a live tenant: Graph filter rejection (HTTP 400) is
     recorded cleanly without aborting the scan.
   - Polls `GET .../queries/{id}` with bounded polls and backoff until `succeeded`,
     then pages `GET .../queries/{id}/records` following `@odata.nextLink`.
2. Sensitivity label names (`InformationProtectionPolicy.Read.All`, Graph beta):
   - Doc:
     https://learn.microsoft.com/en-us/graph/api/security-informationprotection-list-sensitivitylabels?view=graph-rest-beta
   - `GET https://graph.microsoft.com/beta/security/informationProtection/sensitivityLabels`
     to resolve label GUIDs to display names.
3. Purview DLP & Insider Risk alerts (`SecurityAlert.Read.All`, Graph v1.0):
   - Docs:
     https://learn.microsoft.com/en-us/graph/api/security-list-alerts_v2?view=graph-rest-1.0
     https://learn.microsoft.com/en-us/graph/api/resources/security-alert?view=graph-rest-1.0
   - `GET https://graph.microsoft.com/v1.0/security/alerts_v2` filtered by verified
     `microsoft.graph.security.serviceSource` enum values:
     `dataLossPrevention` (Microsoft Purview DLP) and
     `microsoftInsiderRiskManagement` (Microsoft Purview Insider Risk Management).
4. Purview Data Map datasources (optional, per ARM-discovered `Microsoft.Purview/accounts`):
   - Doc:
     https://learn.microsoft.com/en-us/rest/api/purview/scanningdataplane/data-sources/list-all?view=rest-purview-scanningdataplane-2023-09-01
   - `GET https://{account}.purview.azure.com/scan/datasources?api-version=2023-09-01`
   - Token audience `https://purview.azure.net/.default` (UNVERIFIED against a live
     tenant; requires the Purview Data Reader collection role).

Surfaces explicitly not available via API
-----------------------------------------
Microsoft Purview exposes no public Graph or REST API for the DSPM for AI dashboard,
DSPM for AI recommendations, DSPM for AI policies, Purview DLP policy inventory, or
Insider Risk Management policies. These surfaces are reported explicitly as
`unavailable_api` in `unavailable_surfaces` and are never fabricated.
"""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Mapping, Sequence
from urllib.parse import quote, urlencode, urlsplit

import httpx

from collectors.azure_rest import (
    GRAPH_SCOPE,
    AzureRestClient,
    AzureRestError,
    get_bearer_token,
    paginated_with_telemetry,
)
from collectors.telemetry import record_collector_error, record_telemetry
from config import is_purview_ai_enabled

STAGE = "control_plane"
COLLECTOR_PURVIEW_AI = "purview_ai_audit"
ENV_PURVIEW_AI = "CONNECTOR_ENABLE_PURVIEW_AI"

GRAPH_BASE = "https://graph.microsoft.com/v1.0"
GRAPH_BETA_BASE = "https://graph.microsoft.com/beta"
PURVIEW_DATAPLANE_SCOPE = "https://purview.azure.net/.default"
PURVIEW_SCAN_API_VERSION = "2023-09-01"

DEFAULT_LOOKBACK_HOURS = 24
DEFAULT_MAX_POLLS = 15
DEFAULT_POLL_BASE_SECONDS = 2.0
DEFAULT_POLL_MAX_SECONDS = 15.0

AI_OPERATION_FILTERS: tuple[str, ...] = (
    "CopilotInteraction",
    "AIAppInteraction",
    "ConnectedAIAppInteraction",
)

# Verified against Microsoft Graph v1.0 `microsoft.graph.security.serviceSource` enum:
# https://learn.microsoft.com/en-us/graph/api/resources/security-alert?view=graph-rest-1.0
PURVIEW_ALERT_SERVICE_SOURCES: tuple[str, ...] = (
    "dataLossPrevention",
    "microsoftInsiderRiskManagement",
)

UNAVAILABLE_DSPM_SURFACES: tuple[dict[str, str], ...] = (
    {
        "surface": "dspm_for_ai_dashboard",
        "display_name": "Microsoft Purview DSPM for AI Dashboard",
        "status": "unavailable_api",
        "reason": "Not available via API: Microsoft Purview provides no public Graph or ARM REST API for the DSPM for AI dashboard.",
    },
    {
        "surface": "dspm_for_ai_recommendations",
        "display_name": "Microsoft Purview DSPM for AI Recommendations",
        "status": "unavailable_api",
        "reason": "Not available via API: DSPM for AI recommendations are portal-only with no public REST API.",
    },
    {
        "surface": "dspm_for_ai_policies",
        "display_name": "Microsoft Purview DSPM for AI Policies",
        "status": "unavailable_api",
        "reason": "Not available via API: DSPM for AI policies have no public Microsoft Graph or REST API.",
    },
    {
        "surface": "dlp_policy_inventory",
        "display_name": "Microsoft Purview DLP Policy Inventory",
        "status": "unavailable_api",
        "reason": "Not available via API: Purview DLP policy definitions are not exposed via Microsoft Graph REST APIs (only alerts via /security/alerts_v2).",
    },
    {
        "surface": "insider_risk_policies",
        "display_name": "Microsoft Purview Insider Risk Management Policies",
        "status": "unavailable_api",
        "reason": "Not available via API: Insider Risk Management policies have no public Microsoft Graph REST API (only alerts via /security/alerts_v2).",
    },
)

_SAFE_ACCOUNT_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9-]{0,62}$")
_API_ALL = "graph/security/auditLog/queries+sensitivityLabels+alerts_v2+purview/datasources"


def _unavailable_surfaces() -> list[dict[str, str]]:
    return [dict(item) for item in UNAVAILABLE_DSPM_SURFACES]


def _truthy_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    if isinstance(value, str):
        return value.strip().lower() in ("true", "1", "yes")
    return False


def _ci_get(mapping: Mapping[str, Any], *keys: str) -> Any:
    """Case-insensitive dict lookup across candidate keys."""
    for key in keys:
        if key in mapping:
            return mapping[key]
    lower_map = {str(k).lower(): v for k, v in mapping.items()}
    for key in keys:
        low = key.lower()
        if low in lower_map:
            return lower_map[low]
    return None


def _skip(
    telemetry_out: list[dict[str, Any]] | None,
    api_or_table: str,
    api_version: str,
    note: str,
    *,
    status: str = "skipped",
) -> None:
    record_telemetry(
        telemetry_out,
        stage=STAGE,
        collector=COLLECTOR_PURVIEW_AI,
        api_or_table=api_or_table,
        api_version=api_version,
        status=status,
        start_ts=time.perf_counter(),
        note=note,
    )


def _disabled_result(tenant_id: str) -> dict[str, Any]:
    return {
        "status": "disabled_by_default",
        "env_var": ENV_PURVIEW_AI,
        "tenant_id": tenant_id,
        "audit_query": {
            "status": "disabled_by_default",
            "record_count": 0,
            "operation_filters": list(AI_OPERATION_FILTERS),
        },
        "sensitivity_labels": {
            "status": "disabled_by_default",
            "count": 0,
            "labels": [],
        },
        "alerts": {
            "status": "disabled_by_default",
            "total_count": 0,
            "dlp_alerts_count": 0,
            "insider_risk_alerts_count": 0,
            "service_sources": list(PURVIEW_ALERT_SERVICE_SOURCES),
            "items": [],
        },
        "data_map": {
            "status": "disabled_by_default",
            "accounts_checked": 0,
            "datasources": [],
            "account_statuses": [],
        },
        "apps": [],
        "matched_workloads": [],
        "unmatched_apps": [],
        "summary": {
            "total_interactions": 0,
            "apps_observed": 0,
            "total_sensitive_label_hits": 0,
            "total_jailbreak_count": 0,
            "total_xpia_count": 0,
            "web_grounding_apps_count": 0,
        },
        "unavailable_surfaces": _unavailable_surfaces(),
        "note": (
            f"Set {ENV_PURVIEW_AI}=1 with Microsoft Graph AuditLogsQuery.Read.All, "
            "InformationProtectionPolicy.Read.All, and SecurityAlert.Read.All (plus optional "
            "Purview Data Reader) to collect Purview AI interaction audit telemetry."
        ),
    }


# ---------------------------------------------------------------------------
# Strict field allowlisting & per-app/agent aggregation
# ---------------------------------------------------------------------------

def sanitize_audit_record(record: Mapping[str, Any]) -> dict[str, Any]:
    """Extract ONLY allowlisted metadata fields from one Graph `auditLogRecord`.

    Allowlist:
    - `AppHost`, `AppIdentity`, `AgentId`, `AgentName`
    - `AISystemPlugin` (`id`, `name`)
    - `AccessedResources[].SensitivityLabelId`, `AccessedResources[].Type`,
      `AccessedResources[].XPIADetected`
    - `Messages[].JailbreakDetected`

    All message bodies, prompt/response text, file titles, URLs, and arbitrary
    audit payload fields are discarded.
    """
    raw_audit = _ci_get(record, "auditData")
    if isinstance(raw_audit, str):
        try:
            parsed = json.loads(raw_audit)
            audit_data: Mapping[str, Any] = parsed if isinstance(parsed, Mapping) else {}
        except ValueError:
            audit_data = {}
    elif isinstance(raw_audit, Mapping):
        audit_data = raw_audit
    else:
        audit_data = record

    copilot_raw = _ci_get(audit_data, "CopilotEventData", "LLMEventData")
    event_data: Mapping[str, Any] = copilot_raw if isinstance(copilot_raw, Mapping) else audit_data

    app_host = str(_ci_get(event_data, "AppHost") or _ci_get(audit_data, "AppHost") or "").strip()
    app_identity = str(_ci_get(event_data, "AppIdentity") or _ci_get(audit_data, "AppIdentity") or "").strip()
    agent_id = str(_ci_get(audit_data, "AgentId") or _ci_get(event_data, "AgentId") or "").strip()
    agent_name = str(_ci_get(audit_data, "AgentName") or _ci_get(event_data, "AgentName") or "").strip()

    raw_plugins = _ci_get(event_data, "AISystemPlugin", "AISystemPlugins")
    if raw_plugins is None:
        raw_plugins = _ci_get(audit_data, "AISystemPlugin", "AISystemPlugins")
    if isinstance(raw_plugins, Mapping):
        plugin_items: list[Any] = [raw_plugins]
    elif isinstance(raw_plugins, list):
        plugin_items = raw_plugins
    else:
        plugin_items = []

    plugins: list[dict[str, str]] = []
    seen_plugins: set[tuple[str, str]] = set()
    web_grounding = False
    for plg in plugin_items:
        if not isinstance(plg, Mapping):
            continue
        pid = str(_ci_get(plg, "Id", "id") or "").strip()
        pname = str(_ci_get(plg, "Name", "name") or "").strip()
        if not (pid or pname):
            continue
        if pid.lower() == "bingwebsearch":
            web_grounding = True
        pair = (pid, pname)
        if pair not in seen_plugins:
            seen_plugins.add(pair)
            plugins.append({"id": pid, "name": pname})

    raw_resources = _ci_get(event_data, "AccessedResources")
    if raw_resources is None:
        raw_resources = _ci_get(audit_data, "AccessedResources")
    accessed_resources: list[dict[str, Any]] = []
    xpia_count = 0
    if isinstance(raw_resources, list):
        for res in raw_resources:
            if not isinstance(res, Mapping):
                continue
            label_id = str(_ci_get(res, "SensitivityLabelId") or "").strip()
            res_type = str(_ci_get(res, "Type") or "").strip()
            xpia = _truthy_bool(_ci_get(res, "XPIADetected"))
            if xpia:
                xpia_count += 1
            if label_id or res_type or xpia:
                accessed_resources.append(
                    {
                        "sensitivity_label_id": label_id,
                        "type": res_type,
                        "xpia_detected": xpia,
                    }
                )

    raw_messages = _ci_get(event_data, "Messages")
    if raw_messages is None:
        raw_messages = _ci_get(audit_data, "Messages")
    jailbreak_count = 0
    if isinstance(raw_messages, list):
        for msg in raw_messages:
            if isinstance(msg, Mapping) and _truthy_bool(_ci_get(msg, "JailbreakDetected")):
                jailbreak_count += 1
    elif _truthy_bool(_ci_get(event_data, "JailbreakDetected")):
        jailbreak_count = 1

    return {
        "app_host": app_host,
        "app_identity": app_identity,
        "agent_id": agent_id,
        "agent_name": agent_name,
        "plugins": plugins,
        "accessed_resources": accessed_resources,
        "jailbreak_count": jailbreak_count,
        "xpia_count": xpia_count,
        "web_grounding": web_grounding,
    }


def _as_int(value: Any) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def _as_mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


@dataclass
class _AppBucket:
    app_key: str
    entity_kind: str
    agent_id: str = ""
    agent_name: str = ""
    app_identity: str = ""
    app_hosts: set[str] = field(default_factory=set)
    plugins: dict[tuple[str, str], dict[str, str]] = field(default_factory=dict)
    accessed_resource_types: set[str] = field(default_factory=set)
    interaction_count: int = 0
    sensitive_label_hits: int = 0
    label_counts: dict[str, tuple[str, int]] = field(default_factory=dict)
    jailbreak_count: int = 0
    xpia_count: int = 0
    web_grounding: bool = False


def aggregate_ai_interactions(
    sanitized_records: Sequence[Mapping[str, Any]],
    label_names: Mapping[str, str] | None = None,
) -> list[dict[str, Any]]:
    """Aggregate allowlisted AI interaction audit records per app or agent."""
    label_lookup = {str(k).strip().lower(): str(v).strip() for k, v in (label_names or {}).items() if k and v}
    buckets: dict[tuple[str, str], _AppBucket] = {}

    for rec in sanitized_records:
        agent_id = str(rec.get("agent_id") or "").strip()
        agent_name = str(rec.get("agent_name") or "").strip()
        app_identity = str(rec.get("app_identity") or "").strip()
        app_host = str(rec.get("app_host") or "").strip()

        if agent_id:
            key = ("agent", agent_id.lower())
            app_key = agent_id
        elif app_identity:
            key = ("app", app_identity.lower())
            app_key = app_identity
        elif app_host:
            key = ("host", app_host.lower())
            app_key = app_host
        else:
            key = ("unknown", "unattributed")
            app_key = "unattributed"

        bucket = buckets.get(key)
        if bucket is None:
            bucket = _AppBucket(
                app_key=app_key,
                entity_kind=key[0],
                agent_id=agent_id,
                agent_name=agent_name,
                app_identity=app_identity,
            )
            buckets[key] = bucket

        if agent_name and not bucket.agent_name:
            bucket.agent_name = agent_name
        if app_identity and not bucket.app_identity:
            bucket.app_identity = app_identity
        if app_host:
            bucket.app_hosts.add(app_host)

        bucket.interaction_count += 1
        bucket.jailbreak_count += _as_int(rec.get("jailbreak_count"))
        bucket.xpia_count += _as_int(rec.get("xpia_count"))
        if rec.get("web_grounding"):
            bucket.web_grounding = True

        for plg in rec.get("plugins") or []:
            if not isinstance(plg, Mapping):
                continue
            pid = str(plg.get("id") or "").strip()
            pname = str(plg.get("name") or "").strip()
            if pid or pname:
                bucket.plugins[(pid, pname)] = {"id": pid, "name": pname}
                if pid.lower() == "bingwebsearch":
                    bucket.web_grounding = True

        for res in rec.get("accessed_resources") or []:
            if not isinstance(res, Mapping):
                continue
            rtype = str(res.get("type") or "").strip()
            if rtype:
                bucket.accessed_resource_types.add(rtype)
            lid = str(res.get("sensitivity_label_id") or "").strip()
            if lid:
                bucket.sensitive_label_hits += 1
                lid_low = lid.lower()
                existing_lbl = bucket.label_counts.get(lid_low)
                if existing_lbl is None:
                    bucket.label_counts[lid_low] = (lid, 1)
                else:
                    bucket.label_counts[lid_low] = (existing_lbl[0], existing_lbl[1] + 1)

    aggregated: list[dict[str, Any]] = []
    for _k, b in sorted(buckets.items(), key=lambda item: (-item[1].interaction_count, item[1].app_key.lower())):
        label_entries: list[dict[str, Any]] = [
            {
                "id": raw_lid,
                "name": label_lookup.get(lid_low, raw_lid),
                "hit_count": hit_count,
            }
            for lid_low, (raw_lid, hit_count) in sorted(b.label_counts.items(), key=lambda kv: (-kv[1][1], kv[0]))
        ]
        aggregated.append(
            {
                "app_key": b.app_key,
                "entity_kind": b.entity_kind,
                "agent_id": b.agent_id,
                "agent_name": b.agent_name,
                "app_identity": b.app_identity,
                "app_hosts": sorted(b.app_hosts),
                "plugins": [b.plugins[k] for k in sorted(b.plugins)],
                "accessed_resource_types": sorted(b.accessed_resource_types),
                "interaction_count": b.interaction_count,
                "sensitive_label_hits": b.sensitive_label_hits,
                "sensitivity_label_ids": sorted(str(e["id"]) for e in label_entries),
                "sensitivity_labels": label_entries,
                "jailbreak_count": b.jailbreak_count,
                "xpia_count": b.xpia_count,
                "web_grounding": b.web_grounding,
            }
        )
    return aggregated


# ---------------------------------------------------------------------------
# Sub-surface 1: Async AuditLogsQuery (AuditLogsQuery.Read.All)
# ---------------------------------------------------------------------------

def _collect_ai_interaction_audit(
    client: AzureRestClient,
    telemetry_out: list[dict[str, Any]] | None,
    collector_errors: list[dict[str, str]] | None,
    *,
    lookback_hours: int,
    max_polls: int,
    poll_base_seconds: float,
    poll_max_seconds: float,
    sleep: Callable[[float], None],
    now_fn: Callable[[], datetime],
    service_filters: Sequence[str] | None = None,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Launch a read-only Graph audit log search job, poll until succeeded, and page records.

    Note: `POST /v1.0/security/auditLog/queries` initiates a read-only search job
    and does not alter tenant configuration.
    """
    api_queries = "graph/security/auditLog/queries"
    api_records = "graph/security/auditLog/queries/records"
    now = now_fn()
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    start_dt = now - timedelta(hours=max(1, int(lookback_hours)))
    start_iso = start_dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    end_iso = now.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    body: dict[str, Any] = {
        "displayName": f"aispm-ai-interaction-audit-{end_iso}",
        "filterStartDateTime": start_iso,
        "filterEndDateTime": end_iso,
        "operationFilters": list(AI_OPERATION_FILTERS),
    }
    if service_filters:
        body["serviceFilters"] = [str(s) for s in service_filters if str(s).strip()]

    t0 = time.perf_counter()
    try:
        created = client.post_json(f"{GRAPH_BASE}/security/auditLog/queries", body)
    except AzureRestError as exc:
        if exc.status_code in (401, 403):
            record_telemetry(
                telemetry_out, stage=STAGE, collector=COLLECTOR_PURVIEW_AI,
                api_or_table=api_queries, api_version="v1.0", status="skipped", start_ts=t0,
                note=f"rbac_required: HTTP {exc.status_code} {exc.error_code} (grant AuditLogsQuery.Read.All)".strip(),
            )
            return {
                "status": "rbac_required",
                "status_code": exc.status_code,
                "record_count": 0,
                "operation_filters": list(AI_OPERATION_FILTERS),
                "note": "Microsoft Graph returned 401/403; grant AuditLogsQuery.Read.All for AI interaction audit queries.",
            }, []
        if exc.status_code == 400:
            record_telemetry(
                telemetry_out, stage=STAGE, collector=COLLECTOR_PURVIEW_AI,
                api_or_table=api_queries, api_version="v1.0", status="error", start_ts=t0,
                note=f"filter_rejected: HTTP 400 {exc.error_code}".strip(),
            )
            record_collector_error(collector_errors, COLLECTOR_PURVIEW_AI, api_queries, exc)
            return {
                "status": "filter_rejected",
                "status_code": 400,
                "error_code": exc.error_code,
                "record_count": 0,
                "operation_filters": list(AI_OPERATION_FILTERS),
                "note": f"Audit log query filter rejected (HTTP 400 {exc.error_code}).".strip(),
            }, []
        tel_status = "skipped" if exc.status_code == 404 else ("degraded" if exc.status_code == 429 else "error")
        record_telemetry(
            telemetry_out, stage=STAGE, collector=COLLECTOR_PURVIEW_AI,
            api_or_table=api_queries, api_version="v1.0", status=tel_status, start_ts=t0,
            note=f"HTTP {exc.status_code} {exc.error_code}".strip(),
        )
        record_collector_error(collector_errors, COLLECTOR_PURVIEW_AI, api_queries, exc)
        return {
            "status": "degraded" if exc.status_code == 429 else ("unavailable" if exc.status_code == 404 else "error"),
            "status_code": exc.status_code,
            "error_code": exc.error_code,
            "record_count": 0,
            "operation_filters": list(AI_OPERATION_FILTERS),
            "note": str(exc)[:240],
        }, []

    query_id = str(created.get("id") or "").strip()
    if not query_id:
        record_telemetry(
            telemetry_out, stage=STAGE, collector=COLLECTOR_PURVIEW_AI,
            api_or_table=api_queries, api_version="v1.0", status="error", start_ts=t0,
            note="auditLog/queries POST returned no query id",
        )
        return {
            "status": "error",
            "record_count": 0,
            "operation_filters": list(AI_OPERATION_FILTERS),
            "note": "Audit log query creation response did not contain a query id.",
        }, []

    q_status = str(created.get("status") or "notStarted").strip().lower()
    polls = 0
    poll_url = f"{GRAPH_BASE}/security/auditLog/queries/{query_id}"
    while q_status != "succeeded" and polls < max(1, int(max_polls)):
        if q_status in ("failed", "cancelled"):
            break
        polls += 1
        try:
            poll_body = client.get_json(poll_url)
        except AzureRestError as exc:
            tel_status = (
                "skipped" if exc.status_code in (401, 403, 404)
                else "degraded" if exc.status_code == 429
                else "error"
            )
            record_telemetry(
                telemetry_out, stage=STAGE, collector=COLLECTOR_PURVIEW_AI,
                api_or_table=api_queries, api_version="v1.0", status=tel_status, start_ts=t0,
                note=f"poll {polls} failed: HTTP {exc.status_code} {exc.error_code}".strip(),
            )
            if exc.status_code not in (401, 403):
                record_collector_error(collector_errors, COLLECTOR_PURVIEW_AI, f"{api_queries}/{query_id}", exc)
            return {
                "status": "rbac_required" if exc.status_code in (401, 403) else ("degraded" if exc.status_code == 429 else "error"),
                "status_code": exc.status_code,
                "query_id": query_id,
                "polls": polls,
                "record_count": 0,
                "operation_filters": list(AI_OPERATION_FILTERS),
                "note": str(exc)[:240],
            }, []
        q_status = str(poll_body.get("status") or q_status).strip().lower()
        if q_status == "succeeded" or q_status in ("failed", "cancelled"):
            break
        if polls < max(1, int(max_polls)):
            delay = min(float(poll_max_seconds), float(poll_base_seconds) * (1.5 ** (polls - 1)))
            sleep(max(0.0, delay))

    if q_status in ("failed", "cancelled"):
        record_telemetry(
            telemetry_out, stage=STAGE, collector=COLLECTOR_PURVIEW_AI,
            api_or_table=api_queries, api_version="v1.0", status="error", start_ts=t0,
            note=f"query_id={query_id} status={q_status} polls={polls}",
        )
        return {
            "status": "failed",
            "query_id": query_id,
            "query_status": q_status,
            "polls": polls,
            "record_count": 0,
            "operation_filters": list(AI_OPERATION_FILTERS),
            "note": f"Audit log query {query_id} ended with status '{q_status}'.",
        }, []

    if q_status != "succeeded":
        record_telemetry(
            telemetry_out, stage=STAGE, collector=COLLECTOR_PURVIEW_AI,
            api_or_table=api_queries, api_version="v1.0", status="degraded", start_ts=t0,
            note=f"poll_timeout: query_id={query_id} after {polls} polls (last_status={q_status})",
        )
        return {
            "status": "timeout",
            "query_id": query_id,
            "query_status": q_status,
            "polls": polls,
            "record_count": 0,
            "operation_filters": list(AI_OPERATION_FILTERS),
            "note": f"Audit log query {query_id} timed out after {polls} polls (last status: {q_status}).",
        }, []

    record_telemetry(
        telemetry_out, stage=STAGE, collector=COLLECTOR_PURVIEW_AI,
        api_or_table=api_queries, api_version="v1.0", status="ok", start_ts=t0,
        row_count=1, note=f"query_id={query_id} status=succeeded polls={polls}",
    )

    try:
        page_res = paginated_with_telemetry(
            client,
            f"{GRAPH_BASE}/security/auditLog/queries/{query_id}/records",
            telemetry_out=telemetry_out,
            stage=STAGE,
            collector=COLLECTOR_PURVIEW_AI,
            api_or_table=api_records,
            api_version="v1.0",
        )
    except AzureRestError as exc:
        if exc.status_code not in (401, 403):
            record_collector_error(collector_errors, COLLECTOR_PURVIEW_AI, api_records, exc)
        return {
            "status": "rbac_required" if exc.status_code in (401, 403) else ("degraded" if exc.status_code == 429 else "error"),
            "status_code": exc.status_code,
            "query_id": query_id,
            "query_status": "succeeded",
            "polls": polls,
            "record_count": 0,
            "operation_filters": list(AI_OPERATION_FILTERS),
            "note": str(exc)[:240],
        }, []

    sanitized = [sanitize_audit_record(item) for item in page_res.items]
    return {
        "status": "collected" if sanitized else "empty",
        "query_id": query_id,
        "query_status": "succeeded",
        "polls": polls,
        "record_count": len(sanitized),
        "pages": page_res.pages,
        "truncated": page_res.truncated,
        "window_hours": lookback_hours,
        "operation_filters": list(AI_OPERATION_FILTERS),
        "note": f"Retrieved {len(sanitized)} allowlisted AI interaction audit record(s) across {page_res.pages} page(s).",
    }, sanitized


# ---------------------------------------------------------------------------
# Sub-surface 2: Sensitivity Labels (InformationProtectionPolicy.Read.All)
# ---------------------------------------------------------------------------

def _collect_sensitivity_labels(
    client: AzureRestClient,
    telemetry_out: list[dict[str, Any]] | None,
    collector_errors: list[dict[str, str]] | None,
) -> tuple[dict[str, Any], dict[str, str]]:
    """List tenant sensitivity labels (id + display name only) from Graph beta."""
    api = "graph/security/informationProtection/sensitivityLabels"
    url = f"{GRAPH_BETA_BASE}/security/informationProtection/sensitivityLabels"
    try:
        page_res = paginated_with_telemetry(
            client,
            url,
            telemetry_out=telemetry_out,
            stage=STAGE,
            collector=COLLECTOR_PURVIEW_AI,
            api_or_table=api,
            api_version="beta",
        )
    except AzureRestError as exc:
        if exc.status_code in (401, 403):
            return {
                "status": "rbac_required",
                "status_code": exc.status_code,
                "count": 0,
                "labels": [],
                "note": "Microsoft Graph returned 401/403; grant InformationProtectionPolicy.Read.All to resolve sensitivity label names.",
            }, {}
        if exc.status_code == 404:
            return {
                "status": "unavailable",
                "status_code": 404,
                "count": 0,
                "labels": [],
                "note": "Sensitivity labels beta endpoint returned 404 for this tenant.",
            }, {}
        record_collector_error(collector_errors, COLLECTOR_PURVIEW_AI, api, exc)
        return {
            "status": "degraded" if exc.status_code == 429 else "error",
            "status_code": exc.status_code,
            "count": 0,
            "labels": [],
            "note": str(exc)[:240],
        }, {}

    label_map: dict[str, str] = {}
    labels: list[dict[str, str]] = []
    for item in page_res.items:
        lid = str(item.get("id") or "").strip()
        lname = str(item.get("displayName") or item.get("name") or "").strip()
        if not lid:
            continue
        label_map[lid.lower()] = lname or lid
        labels.append({"id": lid, "name": lname or lid})

    return {
        "status": "collected" if labels else "empty",
        "count": len(labels),
        "labels": labels,
        "note": f"Resolved {len(labels)} sensitivity label(s).",
    }, label_map


# ---------------------------------------------------------------------------
# Sub-surface 3: Purview DLP & Insider Risk Alerts (SecurityAlert.Read.All)
# ---------------------------------------------------------------------------

def _collect_purview_alerts(
    client: AzureRestClient,
    telemetry_out: list[dict[str, Any]] | None,
    collector_errors: list[dict[str, str]] | None,
) -> dict[str, Any]:
    """Read Purview DLP and Insider Risk alerts from `/v1.0/security/alerts_v2`."""
    api = "graph/security/alerts_v2"
    filter_expr = " or ".join(f"serviceSource eq '{src}'" for src in PURVIEW_ALERT_SERVICE_SOURCES)
    url = f"{GRAPH_BASE}/security/alerts_v2?{urlencode({'$filter': filter_expr}, quote_via=quote)}"
    try:
        page_res = paginated_with_telemetry(
            client,
            url,
            telemetry_out=telemetry_out,
            stage=STAGE,
            collector=COLLECTOR_PURVIEW_AI,
            api_or_table=api,
            api_version="v1.0",
        )
    except AzureRestError as exc:
        if exc.status_code in (401, 403):
            return {
                "status": "rbac_required",
                "status_code": exc.status_code,
                "total_count": 0,
                "dlp_alerts_count": 0,
                "insider_risk_alerts_count": 0,
                "service_sources": list(PURVIEW_ALERT_SERVICE_SOURCES),
                "items": [],
                "note": "Microsoft Graph returned 401/403; grant SecurityAlert.Read.All to read Purview DLP and Insider Risk alerts.",
            }
        if exc.status_code == 400:
            record_collector_error(collector_errors, COLLECTOR_PURVIEW_AI, api, exc)
            return {
                "status": "filter_rejected",
                "status_code": 400,
                "error_code": exc.error_code,
                "total_count": 0,
                "dlp_alerts_count": 0,
                "insider_risk_alerts_count": 0,
                "service_sources": list(PURVIEW_ALERT_SERVICE_SOURCES),
                "items": [],
                "note": f"alerts_v2 filter rejected (HTTP 400 {exc.error_code}).".strip(),
            }
        if exc.status_code == 404:
            return {
                "status": "unavailable",
                "status_code": 404,
                "total_count": 0,
                "dlp_alerts_count": 0,
                "insider_risk_alerts_count": 0,
                "service_sources": list(PURVIEW_ALERT_SERVICE_SOURCES),
                "items": [],
                "note": "alerts_v2 endpoint returned 404.",
            }
        record_collector_error(collector_errors, COLLECTOR_PURVIEW_AI, api, exc)
        return {
            "status": "degraded" if exc.status_code == 429 else "error",
            "status_code": exc.status_code,
            "total_count": 0,
            "dlp_alerts_count": 0,
            "insider_risk_alerts_count": 0,
            "service_sources": list(PURVIEW_ALERT_SERVICE_SOURCES),
            "items": [],
            "note": str(exc)[:240],
        }

    items: list[dict[str, str]] = []
    dlp_count = 0
    irm_count = 0
    for alert in page_res.items:
        src = str(alert.get("serviceSource") or "").strip()
        if src == "dataLossPrevention":
            dlp_count += 1
        elif src == "microsoftInsiderRiskManagement":
            irm_count += 1
        # Allowlist metadata fields only (never store description or evidence payloads).
        items.append(
            {
                "id": str(alert.get("id") or ""),
                "title": str(alert.get("title") or ""),
                "service_source": src,
                "detection_source": str(alert.get("detectionSource") or ""),
                "category": str(alert.get("category") or ""),
                "severity": str(alert.get("severity") or ""),
                "status": str(alert.get("status") or ""),
                "created_at": str(alert.get("createdDateTime") or ""),
                "last_updated_at": str(alert.get("lastUpdateDateTime") or ""),
            }
        )

    return {
        "status": "collected" if items else "empty",
        "total_count": len(items),
        "dlp_alerts_count": dlp_count,
        "insider_risk_alerts_count": irm_count,
        "service_sources": list(PURVIEW_ALERT_SERVICE_SOURCES),
        "items": items,
        "note": f"Collected {len(items)} Purview alert(s) (DLP={dlp_count}, Insider Risk={irm_count}).",
    }


# ---------------------------------------------------------------------------
# Sub-surface 4: Purview Data Map Datasources (optional, Purview Data Reader)
# ---------------------------------------------------------------------------

def _purview_scan_origin(account: Mapping[str, Any]) -> tuple[str, str]:
    """Return `(account_name, scan_origin_url)` validated to `https://*.purview.azure.com`."""
    name = str(account.get("name") or "").strip()
    endpoints = account.get("endpoints")
    if isinstance(endpoints, Mapping):
        raw_scan = str(endpoints.get("scan") or "").strip()
        if raw_scan:
            parts = urlsplit(raw_scan)
            host = (parts.hostname or "").lower()
            if parts.scheme == "https" and host.endswith(".purview.azure.com"):
                return name or host.split(".", 1)[0], f"https://{host}"
    if name and _SAFE_ACCOUNT_NAME_RE.match(name):
        return name, f"https://{name}.purview.azure.com"
    return name, ""


def _collect_purview_data_map(
    cred: Any,
    purview_accounts: Sequence[Mapping[str, Any]],
    telemetry_out: list[dict[str, Any]] | None,
    collector_errors: list[dict[str, str]] | None,
    *,
    purview_client: AzureRestClient | None = None,
    transport: httpx.BaseTransport | None = None,
    sleep: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    """List Purview Data Map registered datasources for each ARM-discovered account.

    UNVERIFIED against a live tenant: acquires token for `https://purview.azure.net/.default`
    (requires Purview Data Reader collection role) and calls
    `GET https://{account}.purview.azure.com/scan/datasources?api-version=2023-09-01`.
    """
    api = "purview/scan/datasources"
    if not purview_accounts:
        _skip(telemetry_out, api, PURVIEW_SCAN_API_VERSION, "no_purview_accounts", status="empty")
        return {
            "status": "empty",
            "accounts_checked": 0,
            "datasources": [],
            "account_statuses": [],
            "note": "No Microsoft.Purview/accounts discovered in ARM scan.",
        }

    owns_client = purview_client is None
    if purview_client is None:
        token = get_bearer_token(cred, PURVIEW_DATAPLANE_SCOPE)
        if not token:
            _skip(
                telemetry_out, api, PURVIEW_SCAN_API_VERSION,
                f"rbac_required: could not acquire {PURVIEW_DATAPLANE_SCOPE} token",
            )
            return {
                "status": "rbac_required",
                "accounts_checked": 0,
                "datasources": [],
                "account_statuses": [],
                "note": (
                    f"Could not acquire Purview token for {PURVIEW_DATAPLANE_SCOPE}; "
                    "grant Purview Data Reader to inspect Data Map datasources."
                ),
            }
        purview_client = AzureRestClient(token, transport=transport, sleep=sleep)

    datasources: list[dict[str, str]] = []
    account_statuses: list[dict[str, Any]] = []
    succeeded = 0
    rbac_denied = 0

    try:
        for acct in purview_accounts:
            acct_name, origin = _purview_scan_origin(acct)
            if not origin:
                continue
            url = f"{origin}/scan/datasources?api-version={PURVIEW_SCAN_API_VERSION}"
            try:
                page_res = paginated_with_telemetry(
                    purview_client,
                    url,
                    telemetry_out=telemetry_out,
                    stage=STAGE,
                    collector=COLLECTOR_PURVIEW_AI,
                    api_or_table=f"{api} ({acct_name})",
                    api_version=PURVIEW_SCAN_API_VERSION,
                )
            except AzureRestError as exc:
                if exc.status_code in (401, 403):
                    rbac_denied += 1
                    account_statuses.append(
                        {
                            "account": acct_name,
                            "status": "rbac_required",
                            "status_code": exc.status_code,
                            "note": "Purview Data Reader collection role required.",
                        }
                    )
                elif exc.status_code == 404:
                    account_statuses.append(
                        {
                            "account": acct_name,
                            "status": "unavailable",
                            "status_code": 404,
                            "note": "Purview scan datasources endpoint returned 404.",
                        }
                    )
                else:
                    record_collector_error(collector_errors, COLLECTOR_PURVIEW_AI, f"purview/{acct_name}", exc)
                    account_statuses.append(
                        {
                            "account": acct_name,
                            "status": "degraded" if exc.status_code == 429 else "error",
                            "status_code": exc.status_code,
                            "note": str(exc)[:200],
                        }
                    )
                continue

            succeeded += 1
            acct_count = 0
            for ds in page_res.items:
                props = _as_mapping(ds.get("properties"))
                coll = _as_mapping(props.get("collection"))
                datasources.append(
                    {
                        "account_name": acct_name,
                        "name": str(ds.get("name") or ""),
                        "kind": str(ds.get("kind") or ""),
                        "collection": str(coll.get("referenceName") or ""),
                        "endpoint": str(props.get("endpoint") or props.get("serverEndpoint") or ""),
                        "resource_group": str(props.get("resourceGroup") or ""),
                        "subscription_id": str(props.get("subscriptionId") or ""),
                        "location": str(props.get("location") or ""),
                    }
                )
                acct_count += 1
            account_statuses.append(
                {
                    "account": acct_name,
                    "status": "collected" if acct_count else "empty",
                    "datasource_count": acct_count,
                }
            )
    finally:
        if owns_client:
            purview_client.close()

    if succeeded > 0:
        status = "partial" if len(account_statuses) > succeeded else ("collected" if datasources else "empty")
    elif rbac_denied > 0:
        status = "rbac_required"
    else:
        status = "error" if account_statuses else "empty"

    return {
        "status": status,
        "accounts_checked": len(account_statuses),
        "datasources": datasources,
        "account_statuses": account_statuses,
        "note": f"Inspected {len(account_statuses)} Purview account(s); discovered {len(datasources)} Data Map datasource(s).",
    }


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def collect_purview_ai_posture(
    cred: Any,
    tenant_id: str,
    purview_accounts: Sequence[Mapping[str, Any]] = (),
    telemetry_out: list[dict[str, Any]] | None = None,
    *,
    client: AzureRestClient | None = None,
    purview_client: AzureRestClient | None = None,
    transport: httpx.BaseTransport | None = None,
    collector_errors: list[dict[str, str]] | None = None,
    lookback_hours: int = DEFAULT_LOOKBACK_HOURS,
    max_polls: int = DEFAULT_MAX_POLLS,
    poll_base_seconds: float = DEFAULT_POLL_BASE_SECONDS,
    poll_max_seconds: float = DEFAULT_POLL_MAX_SECONDS,
    sleep: Callable[[float], None] = time.sleep,
    now_fn: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
    service_filters: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Collect Purview AI interaction audit, sensitivity labels, Purview alerts, and Data Map datasources.

    Returns immediately with `status="disabled_by_default"` and makes zero HTTP or
    token calls unless `CONNECTOR_ENABLE_PURVIEW_AI=1`.
    """
    if not is_purview_ai_enabled():
        _skip(
            telemetry_out,
            _API_ALL,
            "v1.0/beta/2023-09-01",
            f"disabled_by_default (set {ENV_PURVIEW_AI}=1)",
        )
        return _disabled_result(tenant_id)

    owns_graph_client = client is None
    graph_token_missing = False
    if client is None:
        graph_token = get_bearer_token(cred, GRAPH_SCOPE)
        if not graph_token:
            graph_token_missing = True
            _skip(
                telemetry_out,
                "graph/security/auditLog/queries+sensitivityLabels+alerts_v2",
                "v1.0/beta",
                "rbac_required: could not acquire graph.microsoft.com token",
            )
        else:
            client = AzureRestClient(graph_token, transport=transport, sleep=sleep)

    if graph_token_missing or client is None:
        audit_meta: dict[str, Any] = {
            "status": "rbac_required",
            "record_count": 0,
            "operation_filters": list(AI_OPERATION_FILTERS),
            "note": "Could not acquire Microsoft Graph token for tenant.",
        }
        sanitized_records: list[dict[str, Any]] = []
        labels_meta: dict[str, Any] = {
            "status": "rbac_required",
            "count": 0,
            "labels": [],
            "note": "Could not acquire Microsoft Graph token for tenant.",
        }
        label_map: dict[str, str] = {}
        alerts_meta: dict[str, Any] = {
            "status": "rbac_required",
            "total_count": 0,
            "dlp_alerts_count": 0,
            "insider_risk_alerts_count": 0,
            "service_sources": list(PURVIEW_ALERT_SERVICE_SOURCES),
            "items": [],
            "note": "Could not acquire Microsoft Graph token for tenant.",
        }
    else:
        try:
            audit_meta, sanitized_records = _collect_ai_interaction_audit(
                client,
                telemetry_out,
                collector_errors,
                lookback_hours=lookback_hours,
                max_polls=max_polls,
                poll_base_seconds=poll_base_seconds,
                poll_max_seconds=poll_max_seconds,
                sleep=sleep,
                now_fn=now_fn,
                service_filters=service_filters,
            )
            labels_meta, label_map = _collect_sensitivity_labels(client, telemetry_out, collector_errors)
            alerts_meta = _collect_purview_alerts(client, telemetry_out, collector_errors)
        finally:
            if owns_graph_client:
                client.close()

    data_map_meta = _collect_purview_data_map(
        cred,
        purview_accounts,
        telemetry_out,
        collector_errors,
        purview_client=purview_client,
        transport=transport,
        sleep=sleep,
    )

    apps = aggregate_ai_interactions(sanitized_records, label_map)
    summary_stats = {
        "total_interactions": sum(int(a["interaction_count"]) for a in apps),
        "apps_observed": len(apps),
        "total_sensitive_label_hits": sum(int(a["sensitive_label_hits"]) for a in apps),
        "total_jailbreak_count": sum(int(a["jailbreak_count"]) for a in apps),
        "total_xpia_count": sum(int(a["xpia_count"]) for a in apps),
        "web_grounding_apps_count": sum(1 for a in apps if a.get("web_grounding")),
    }

    sub_statuses = [
        str(audit_meta.get("status") or ""),
        str(labels_meta.get("status") or ""),
        str(alerts_meta.get("status") or ""),
    ]
    if purview_accounts:
        sub_statuses.append(str(data_map_meta.get("status") or ""))

    if any(st in ("collected", "empty", "partial") for st in sub_statuses):
        overall_status = "collected"
    elif all(st == "rbac_required" for st in sub_statuses if st):
        overall_status = "rbac_required"
    elif audit_meta.get("status") in ("timeout", "filter_rejected", "rbac_required"):
        overall_status = str(audit_meta["status"])
    elif any(st == "rbac_required" for st in sub_statuses):
        overall_status = "rbac_required"
    else:
        overall_status = "error"

    note = (
        f"Purview AI audit: {summary_stats['total_interactions']} interaction(s) across "
        f"{summary_stats['apps_observed']} app(s)/agent(s), "
        f"{alerts_meta.get('total_count', 0)} Purview alert(s), "
        f"{len(data_map_meta.get('datasources') or [])} Data Map datasource(s). "
        f"Sub-surface statuses: audit={audit_meta.get('status')}, "
        f"labels={labels_meta.get('status')}, alerts={alerts_meta.get('status')}, "
        f"data_map={data_map_meta.get('status')}."
    )

    return {
        "status": overall_status,
        "env_var": ENV_PURVIEW_AI,
        "tenant_id": tenant_id,
        "audit_query": audit_meta,
        "sensitivity_labels": labels_meta,
        "alerts": alerts_meta,
        "data_map": data_map_meta,
        "apps": apps,
        "matched_workloads": [],
        "unmatched_apps": list(apps),
        "summary": summary_stats,
        "unavailable_surfaces": _unavailable_surfaces(),
        "note": note,
    }


# ---------------------------------------------------------------------------
# Workload correlation / evidence attachment
# ---------------------------------------------------------------------------

def _index_workloads(
    workloads: Sequence[Any],
    entra_identity: Mapping[str, Any] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Build lowercase lookup maps for `(agent_id -> workload, app_id -> workload)`."""
    agent_id_map: dict[str, Any] = {}
    app_id_map: dict[str, Any] = {}

    entra_name_to_ids: dict[str, list[str]] = {}
    if isinstance(entra_identity, Mapping):
        for group_key in ("ai_service_principals", "ai_applications", "agent_identities"):
            for entry in entra_identity.get(group_key) or []:
                if not isinstance(entry, Mapping):
                    continue
                dname = str(entry.get("display_name") or "").strip().lower()
                if not dname:
                    continue
                ids = [str(entry.get(k) or "").strip().lower() for k in ("app_id", "id") if entry.get(k)]
                if ids:
                    entra_name_to_ids.setdefault(dname, []).extend(ids)

    for w in workloads:
        raw = getattr(w, "raw_evidence", None) or {}
        if not isinstance(raw, Mapping):
            raw = {}
        tags = getattr(w, "tags", None) or {}
        if not isinstance(tags, Mapping):
            tags = {}

        arm_acct = _as_mapping(raw.get("arm_account"))
        arm_comp = _as_mapping(raw.get("arm_compute"))
        copilot_meta = _as_mapping(raw.get("copilot_studio"))
        pp_meta = _as_mapping(raw.get("power_platform"))

        # Agent ID candidates (Copilot Studio, Power Platform, Bot Service, Foundry agents)
        agent_candidates: list[str] = []
        for src in (raw, copilot_meta, pp_meta, arm_acct):
            for key in ("agent_id", "bot_id", "copilot_agent_id"):
                val = str(src.get(key) or "").strip()
                if val:
                    agent_candidates.append(val)
        for key in ("agent_id", "agentId", "copilot_agent_id"):
            val = str(tags.get(key) or "").strip()
            if val:
                agent_candidates.append(val)
        for fa in raw.get("foundry_agents") or []:
            if isinstance(fa, Mapping) and fa.get("id"):
                agent_candidates.append(str(fa["id"]).strip())

        rtype_low = str(getattr(w, "resource_type", "") or "").lower()
        sk_low = str(getattr(w, "service_kind", "") or "").lower()
        cat_low = str(getattr(w, "service_category", "") or "").lower()
        if any(tok in f"{rtype_low} {sk_low} {cat_low}" for tok in ("copilot", "powerplatform", "botservice", "agent")):
            wid = str(getattr(w, "id", "") or "").strip()
            rid = str(getattr(w, "resource_id", "") or "").strip()
            if wid:
                agent_candidates.append(wid)
            if rid:
                agent_candidates.append(rid)
                leaf = rid.rsplit("/", 1)[-1].strip()
                if leaf:
                    agent_candidates.append(leaf)

        for cand in agent_candidates:
            agent_id_map.setdefault(cand.lower(), w)

        # App ID candidates (Foundry, Azure OpenAI, compute apps, Bot MSA app ID, Entra links)
        app_candidates: list[str] = []
        for src in (raw, arm_acct, arm_comp):
            for key in ("app_id", "appId", "msa_app_id", "principal_id", "custom_subdomain"):
                val = str(src.get(key) or "").strip()
                if val:
                    app_candidates.append(val)
        for key in ("app_id", "appId", "entra_app_id"):
            val = str(tags.get(key) or "").strip()
            if val:
                app_candidates.append(val)

        w_name = str(getattr(w, "name", "") or "").strip()
        w_id = str(getattr(w, "id", "") or "").strip()
        w_rid = str(getattr(w, "resource_id", "") or "").strip()
        for val in (w_id, w_rid, w_name):
            if val:
                app_candidates.append(val)
        if w_name:
            app_candidates.extend(entra_name_to_ids.get(w_name.lower(), ()))

        for cand in app_candidates:
            app_id_map.setdefault(cand.lower(), w)

    return agent_id_map, app_id_map


def _merge_workload_purview_evidence(
    existing: Mapping[str, Any] | None,
    app_entry: Mapping[str, Any],
    matched_by: str,
) -> dict[str, Any]:
    prev: dict[str, Any] = dict(existing or {})
    hosts = {str(h) for h in (*(prev.get("app_hosts") or []), *(app_entry.get("app_hosts") or [])) if h}
    res_types = {str(r) for r in (*(prev.get("accessed_resource_types") or []), *(app_entry.get("accessed_resource_types") or [])) if r}

    plugins_by_key: dict[tuple[str, str], dict[str, str]] = {}
    for plg in (*(prev.get("plugins") or []), *(app_entry.get("plugins") or [])):
        if isinstance(plg, Mapping):
            pid = str(plg.get("id") or "")
            pname = str(plg.get("name") or "")
            plugins_by_key[(pid, pname)] = {"id": pid, "name": pname}

    labels_by_id: dict[str, dict[str, Any]] = {}
    for lbl in (*(prev.get("sensitivity_labels") or []), *(app_entry.get("sensitivity_labels") or [])):
        if not isinstance(lbl, Mapping):
            continue
        lid = str(lbl.get("id") or "").strip()
        if not lid:
            continue
        lid_low = lid.lower()
        cur = labels_by_id.get(lid_low)
        if cur is None:
            labels_by_id[lid_low] = {
                "id": lid,
                "name": str(lbl.get("name") or lid),
                "hit_count": _as_int(lbl.get("hit_count")),
            }
        else:
            cur["hit_count"] = _as_int(cur.get("hit_count")) + _as_int(lbl.get("hit_count"))

    matched_entries = list(prev.get("matched_entries") or [])
    matched_entries.append(
        {
            "app_key": str(app_entry.get("app_key") or ""),
            "agent_id": str(app_entry.get("agent_id") or ""),
            "agent_name": str(app_entry.get("agent_name") or ""),
            "app_identity": str(app_entry.get("app_identity") or ""),
            "matched_by": matched_by,
            "interaction_count": _as_int(app_entry.get("interaction_count")),
        }
    )

    sorted_labels = sorted(labels_by_id.values(), key=lambda x: (-_as_int(x["hit_count"]), str(x["id"]).lower()))
    return {
        "interaction_count": _as_int(prev.get("interaction_count")) + _as_int(app_entry.get("interaction_count")),
        "sensitive_label_hits": _as_int(prev.get("sensitive_label_hits")) + _as_int(app_entry.get("sensitive_label_hits")),
        "sensitivity_label_ids": sorted(str(e["id"]) for e in sorted_labels),
        "sensitivity_labels": sorted_labels,
        "jailbreak_count": _as_int(prev.get("jailbreak_count")) + _as_int(app_entry.get("jailbreak_count")),
        "xpia_count": _as_int(prev.get("xpia_count")) + _as_int(app_entry.get("xpia_count")),
        "web_grounding": bool(prev.get("web_grounding")) or bool(app_entry.get("web_grounding")),
        "app_hosts": sorted(hosts),
        "plugins": [plugins_by_key[k] for k in sorted(plugins_by_key)],
        "accessed_resource_types": sorted(res_types),
        "matched_entries": matched_entries,
    }


def attach_purview_ai_evidence(
    workloads: Sequence[Any],
    purview_summary: dict[str, Any] | None,
    *,
    entra_identity: Mapping[str, Any] | None = None,
) -> dict[str, Any] | None:
    """Attach per-app/agent Purview AI interaction summaries to matching workloads.

    Matching order:
    1. Copilot Studio / Power Platform / Foundry agents by `agent_id`.
    2. Foundry, Azure OpenAI, and Entra-linked apps by `app_identity` / `app_id`.

    Unmatched app entries remain in `purview_summary["unmatched_apps"]` alongside the
    tenant-level summary and API-unavailable surface inventory.
    """
    if not isinstance(purview_summary, dict):
        return purview_summary

    apps = [a for a in (purview_summary.get("apps") or []) if isinstance(a, Mapping)]
    if not apps:
        purview_summary["matched_workloads"] = []
        purview_summary["unmatched_apps"] = []
        return purview_summary

    agent_id_map, app_id_map = _index_workloads(workloads, entra_identity=entra_identity)
    matched_workloads: list[dict[str, Any]] = []
    unmatched_apps: list[dict[str, Any]] = []

    for app_entry in apps:
        target: Any = None
        matched_by = ""
        agent_id = str(app_entry.get("agent_id") or "").strip().lower()
        app_identity = str(app_entry.get("app_identity") or "").strip().lower()

        if agent_id and agent_id in agent_id_map:
            target = agent_id_map[agent_id]
            matched_by = "agent_id"
        elif app_identity and app_identity in app_id_map:
            target = app_id_map[app_identity]
            matched_by = "app_id"

        if target is None:
            unmatched_apps.append(dict(app_entry))
            continue

        raw = getattr(target, "raw_evidence", None)
        if not isinstance(raw, dict):
            raw = {}
            setattr(target, "raw_evidence", raw)
        raw["purview_ai"] = _merge_workload_purview_evidence(raw.get("purview_ai"), app_entry, matched_by)

        sources = getattr(target, "discovery_sources", None)
        if isinstance(sources, list) and "Purview AI Interaction Audit" not in sources:
            sources.append("Purview AI Interaction Audit")

        matched_workloads.append(
            {
                "workload_id": str(getattr(target, "id", "") or ""),
                "workload_name": str(getattr(target, "name", "") or ""),
                "app_key": str(app_entry.get("app_key") or ""),
                "matched_by": matched_by,
                "interaction_count": _as_int(app_entry.get("interaction_count")),
            }
        )

    purview_summary["matched_workloads"] = matched_workloads
    purview_summary["unmatched_apps"] = unmatched_apps
    return purview_summary
