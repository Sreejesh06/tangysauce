"""
Opt-in Read-Only Collector: Power Platform, Copilot Studio & Agent 365
(`connector/collectors/power_platform.py`).

Researched 2026-12-16 on learn.microsoft.com. All live HTTP paths below are
UNVERIFIED against a live tenant (offline unit-tested via `httpx.MockTransport`);
every endpoint is strictly read-only (`GET` only) and error-isolated so HTTP
401/403/404/429/5xx cleanly record `rbac_required` / `unsupported` / error
telemetry without aborting the scan.

Opt-in gate:
- Disabled by default (`CONNECTOR_ENABLE_POWER_PLATFORM=1` required). When off,
  zero tokens are requested, zero HTTP calls are made, and telemetry records
  `disabled_by_default`.

Audiences (separate bearer token and dedicated `httpx.Client` per audience):
1. Power Platform Environments (`https://api.powerplatform.com/.default`):
   - `GET https://api.powerplatform.com/environmentmanagement/environments?api-version=2024-10-01`
     (preview, unverified on live tenant; pages via `@odata.nextlink` / `@odata.nextLink`).
   - Required role: Power Platform RBAC "Power Platform reader" at `/tenants/{tenantId}`.
   - Allowlisted fields only: `id`, `displayName`, `type`, `state`, `geo`, `url`.
   - Docs:
     https://learn.microsoft.com/en-us/rest/api/power-platform/environmentmanagement/environments/list-environments-for-user
     https://learn.microsoft.com/en-us/power-platform/admin/programmability-authentication-v2
     https://learn.microsoft.com/en-us/power-platform/admin/programmability-tutorial-rbac-role-assignment

2. Copilot Studio Agents via Dataverse (`{env_url}/.default`, per environment):
   - `GET {url}/api/data/v9.2/bots?$select=...` (unverified on live tenant).
   - `GET {url}/api/data/v9.2/botcomponents?$filter=_parentbotid_value eq {botid}&$select=...`
     (unverified on live tenant).
   - Required access: per-environment Dataverse application user with a custom
     read-only role granting Read on `bot`, `botcomponent`, `connectionreference`,
     and `workflow`. Per-environment 403/404 failures are isolated.
   - NEVER requests or stores `data` or `content` columns (which can hold prompts).
   - Channels and generative orchestration config schemas are undocumented and
     explicitly reported as `unsupported`.
   - Docs:
     https://learn.microsoft.com/en-us/power-apps/developer/data-platform/reference/entities/bot
     https://learn.microsoft.com/en-us/power-apps/developer/data-platform/reference/entities/botcomponent

3. Agent 365 / M365 Copilot Agents (`https://graph.microsoft.com/.default`):
   - `GET https://graph.microsoft.com/v1.0/copilot/admin/catalog/packages`
     (`CopilotPackages.Read.All`; requires Agent 365 licence; unverified live).
     Doc: https://learn.microsoft.com/en-us/microsoft-365/copilot/extensibility/api/admin-settings/package/copilotpackages-list
   - `GET https://graph.microsoft.com/v1.0/servicePrincipals/microsoft.graph.agentIdentity`
     (`AgentIdentity.Read.All`; max 100/page; reuses Entra Agent IDs from
     `collect_entra_identity_posture` / shared helper in `azure_optional.py` to
     avoid duplicating Entra agent-identity calls; unverified live).
   - `GET https://graph.microsoft.com/v1.0/applications/microsoft.graph.agentIdentityBlueprint`
     (`AgentIdentityBlueprint.Read.All`; unverified live).
   - Optional & unstable beta: `GET https://graph.microsoft.com/beta/agentRegistry/agentInstances`
     (`AgentInstance.Read.All`; marked for replacement — 404/403/errors isolated; unverified live).
   - Join key: catalog package `agentIdentityId` -> `agentIdentity.id`.

4. Power Automate Flows:
   - Intentionally SKIPPED and explicitly recorded as `unsupported`: the Flow
     admin API requires a management app registration (admin-equivalent, no
     read-only option) and its REST path is undocumented.
"""

from __future__ import annotations

import re
import time
from typing import Any, Callable
from urllib.parse import urlsplit

import httpx

from collectors import azure_optional
from collectors.azure_rest import (
    GRAPH_SCOPE,
    RETRYABLE_STATUS_CODES,
    SAFETY_MAX_PAGES,
    AzureRestClient,
    AzureRestError,
    PageResult,
    compute_backoff_seconds,
    get_bearer_token,
    paginated_with_telemetry,
    parse_retry_after,
)
from collectors.telemetry import record_collector_error, record_telemetry
from config import is_power_platform_enabled
from models import DiscoveredWorkload

STAGE = "control_plane"

ENV_POWER_PLATFORM = "CONNECTOR_ENABLE_POWER_PLATFORM"

COLLECTOR_POWER_PLATFORM = "power_platform"
COLLECTOR_COPILOT_STUDIO = "copilot_studio_dataverse"
COLLECTOR_AGENT365 = "agent365_graph"
COLLECTOR_POWER_AUTOMATE = "power_automate"

POWER_PLATFORM_SCOPE = "https://api.powerplatform.com/.default"
POWER_PLATFORM_API_VERSION = "2024-10-01"
POWER_PLATFORM_ENVIRONMENTS_URL = (
    f"https://api.powerplatform.com/environmentmanagement/environments"
    f"?api-version={POWER_PLATFORM_API_VERSION}"
)

DATAVERSE_API_VERSION = "v9.2"
GRAPH_COPILOT_PACKAGES_URL = f"{azure_optional.GRAPH_BASE}/copilot/admin/catalog/packages"
GRAPH_AGENT_BLUEPRINTS_URL = f"{azure_optional.GRAPH_BASE}/applications/microsoft.graph.agentIdentityBlueprint"
GRAPH_AGENT_INSTANCES_BETA_URL = f"{azure_optional.GRAPH_BETA_BASE}/agentRegistry/agentInstances"

# Security invariant: Dataverse `data` and `content` columns can contain raw
# system prompts, instructions, or secret/config blobs and must NEVER be
# requested in `$select` or retained in output.
FORBIDDEN_DATAVERSE_FIELDS: frozenset[str] = frozenset({"data", "content"})

ENV_ALLOWLIST_FIELDS: tuple[str, ...] = (
    "id",
    "displayName",
    "type",
    "state",
    "geo",
    "url",
)

BOT_SELECT_FIELDS: tuple[str, ...] = (
    "botid",
    "name",
    "schemaname",
    "language",
    "statecode",
    "publishedon",
    "authenticationmode",
    "authenticationtrigger",
    "accesscontrolpolicy",
    "createdon",
    "modifiedon",
    "_ownerid_value",
    "runtimeprovider",
    "template",
    "origin",
)

BOTCOMPONENT_SELECT_FIELDS: tuple[str, ...] = (
    "botcomponentid",
    "componenttype",
    "name",
    "schemaname",
    "category",
    "statecode",
)

CATALOG_PACKAGE_ALLOWLIST_FIELDS: tuple[str, ...] = (
    "id",
    "displayName",
    "type",
    "isBlocked",
    "publisher",
    "availableTo",
    "deployedTo",
    "elementTypes",
    "platform",
    "agentIdentityId",
    "lastModifiedDateTime",
)

# Dataverse `bot.authenticationmode` option set
AUTH_MODE_MAP: dict[int, str] = {
    1: "None",
    2: "Integrated",
    3: "Custom Entra ID",
    4: "Generic OAuth2",
}

# Dataverse `bot.accesscontrolpolicy` option set
ACCESS_CONTROL_POLICY_MAP: dict[int, str] = {
    0: "Any",
    1: "Agent readers",
    2: "Group membership",
    3: "Any multi-tenant",
}

# Dataverse `botcomponent.componenttype` option set (relevant governance types)
BOT_COMPONENT_TYPE_MAP: dict[int, str] = {
    15: "Custom GPT",
    16: "Knowledge Source",
    17: "External Trigger",
    18: "Copilot Settings",
}

POWER_AUTOMATE_UNSUPPORTED_REASON = (
    "Skipped: the Power Automate Flow admin API requires a management app registration "
    "(admin-equivalent privilege with no read-only option) and its REST path is undocumented."
)

COPILOT_CHANNELS_UNSUPPORTED_REASON = (
    "Copilot Studio Dataverse channels schema is undocumented; channel posture is not queried."
)

COPILOT_GENERATIVE_CONFIG_UNSUPPORTED_REASON = (
    "Copilot Studio generative orchestration config schema is undocumented and may reside in "
    "botcomponent.data, which is never queried."
)

_SAFE_BOTID_RE = re.compile(r"^[0-9a-fA-F\-_]+$")


def _assert_no_forbidden_select(fields: tuple[str, ...]) -> None:
    forbidden = {f.strip().lower() for f in fields} & FORBIDDEN_DATAVERSE_FIELDS
    if forbidden:  # pragma: no cover - defensive invariant
        raise ValueError(f"Forbidden Dataverse $select fields: {sorted(forbidden)}")


_assert_no_forbidden_select(BOT_SELECT_FIELDS)
_assert_no_forbidden_select(BOTCOMPONENT_SELECT_FIELDS)


def _coerce_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    try:
        return int(str(value).strip())
    except ValueError:
        return None


def _extract_next_link(payload: dict[str, Any]) -> str | None:
    """Extract OData nextLink case-insensitively (`@odata.nextlink`, `@odata.nextLink`, `nextLink`)."""
    for key, val in payload.items():
        if str(key).lower() in ("@odata.nextlink", "nextlink") and val:
            link = str(val).strip()
            if link:
                return link
    return None


def _is_valid_https_url(url: str) -> bool:
    parts = urlsplit(url)
    return parts.scheme.lower() == "https" and bool(parts.netloc)


def _same_https_origin(base_url: str, candidate_url: str) -> bool:
    base = urlsplit(base_url)
    cand = urlsplit(candidate_url)
    return (
        cand.scheme.lower() == "https"
        and bool(cand.netloc)
        and cand.netloc.lower() == base.netloc.lower()
    )


def _strip_query(url: str) -> str:
    return url.split("?", 1)[0]


def _error_code(resp: httpx.Response) -> str:
    try:
        body = resp.json()
    except ValueError:
        return ""
    err = body.get("error") if isinstance(body, dict) else None
    return str(err.get("code") or "") if isinstance(err, dict) else ""


class _ReadOnlyODataClient:
    """Dedicated strictly read-only (`GET` only) httpx client bound to a single audience token.

    Handles retries/backoff on 429/5xx/transport errors and case-insensitive
    `@odata.nextlink` / `@odata.nextLink` pagination. Never sends mutations and
    never logs tokens or query parameters in error strings.
    """

    def __init__(
        self,
        token: str,
        *,
        timeout: float = 15.0,
        max_retries: int = 3,
        base_delay: float = 0.4,
        transport: httpx.BaseTransport | None = None,
        sleep: Callable[[float], None] = time.sleep,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        self._client = httpx.Client(timeout=timeout, transport=transport)
        self._headers = {
            "Authorization": f"Bearer {token}",
            "Accept": "application/json",
            **(extra_headers or {}),
        }
        self._max_retries = max_retries
        self._base_delay = base_delay
        self._sleep = sleep
        self.retries = 0

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "_ReadOnlyODataClient":
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

    def get_json(self, url: str) -> dict[str, Any]:
        last_exc: Exception | None = None
        for attempt in range(self._max_retries + 1):
            try:
                resp = self._client.get(url, headers=self._headers)
            except httpx.TransportError as exc:
                last_exc = exc
                if attempt < self._max_retries:
                    self.retries += 1
                    self._sleep(compute_backoff_seconds(attempt, base_delay=self._base_delay))
                    continue
                raise AzureRestError(f"HTTP transport error for {_strip_query(url)}: {type(exc).__name__}") from exc

            if resp.status_code in RETRYABLE_STATUS_CODES and attempt < self._max_retries:
                self.retries += 1
                self._sleep(
                    compute_backoff_seconds(attempt, parse_retry_after(resp.headers), base_delay=self._base_delay)
                )
                continue
            if resp.status_code >= 400:
                raise AzureRestError(
                    f"HTTP {resp.status_code} for {_strip_query(url)}",
                    status_code=resp.status_code,
                    headers=resp.headers,
                    error_code=_error_code(resp),
                )
            if not resp.content:
                return {}
            try:
                data = resp.json()
            except ValueError as exc:
                raise AzureRestError(f"Invalid JSON from {_strip_query(url)}", status_code=resp.status_code) from exc
            return data if isinstance(data, dict) else {"value": data}
        raise AzureRestError(f"HTTP transport error for {_strip_query(url)}: {last_exc}")  # pragma: no cover

    def get_paginated(self, url: str, *, max_pages: int = SAFETY_MAX_PAGES) -> PageResult:
        result = PageResult()
        retries_before = self.retries
        next_url: str | None = url
        seen: set[str] = set()
        while next_url:
            if result.pages >= max_pages:
                result.truncated = True
                break
            payload = self.get_json(next_url)
            result.pages += 1
            raw_items = payload.get("value")
            if isinstance(raw_items, list):
                result.items.extend(x for x in raw_items if isinstance(x, dict))
            nxt = _extract_next_link(payload)
            if nxt and nxt not in seen and _same_https_origin(url, nxt):
                seen.add(nxt)
                next_url = nxt
            else:
                next_url = None
        result.retries = self.retries - retries_before
        return result


def _status_from_error(exc: AzureRestError) -> tuple[str, str]:
    """Return `(surface_status, telemetry_status)` for a REST error."""
    if exc.status_code in (401, 403):
        return "rbac_required", "skipped"
    if exc.status_code == 404:
        return "unsupported", "skipped"
    if exc.status_code == 429:
        return "error", "degraded"
    return "error", "error"


def _tag_last_telemetry_note(telemetry_out: list[dict[str, Any]] | None, tag: str) -> None:
    """Prefix the most recent telemetry row's note with `tag` (e.g. rbac_required/unsupported) if absent."""
    if not telemetry_out or not tag:
        return
    last = telemetry_out[-1]
    existing = str(last.get("note") or "")
    if tag not in existing:
        last["note"] = f"{tag}: {existing}".strip(": ")[:240]


def _unsupported_surfaces() -> dict[str, dict[str, str]]:
    return {
        "copilot_studio_channels": {
            "status": "unsupported",
            "reason": COPILOT_CHANNELS_UNSUPPORTED_REASON,
        },
        "copilot_studio_generative_config": {
            "status": "unsupported",
            "reason": COPILOT_GENERATIVE_CONFIG_UNSUPPORTED_REASON,
        },
        "power_automate_flows": {
            "status": "unsupported",
            "reason": POWER_AUTOMATE_UNSUPPORTED_REASON,
        },
    }


def _power_automate_record() -> dict[str, str]:
    return {
        "status": "unsupported",
        "reason": POWER_AUTOMATE_UNSUPPORTED_REASON,
    }


# ---------------------------------------------------------------------------
# 1. Power Platform Environments
# ---------------------------------------------------------------------------


def _parse_environment(raw: dict[str, Any]) -> dict[str, str] | None:
    """Keep ONLY allowlisted environment metadata: id, displayName, type, state, geo, url."""
    raw_props = raw.get("properties")
    props: dict[str, Any] = raw_props if isinstance(raw_props, dict) else {}
    raw_linked = props.get("linkedEnvironmentMetadata")
    linked: dict[str, Any] = raw_linked if isinstance(raw_linked, dict) else {}
    raw_states = props.get("states")
    states: dict[str, Any] = raw_states if isinstance(raw_states, dict) else {}
    raw_mgmt = states.get("management")
    mgmt_state = str(raw_mgmt.get("id") or "") if isinstance(raw_mgmt, dict) else ""

    env_id = str(raw.get("id") or raw.get("name") or "").strip()
    if not env_id:
        return None
    display_name = str(raw.get("displayName") or props.get("displayName") or "").strip()
    env_type = str(raw.get("type") or props.get("environmentSku") or props.get("type") or "").strip()
    env_state = str(raw.get("state") or props.get("provisioningState") or mgmt_state or "").strip()
    geo = str(raw.get("geo") or raw.get("location") or props.get("azureRegion") or "").strip()
    url = str(raw.get("url") or linked.get("instanceUrl") or props.get("instanceUrl") or "").strip().rstrip("/")

    return {
        "id": env_id,
        "displayName": display_name,
        "type": env_type,
        "state": env_state,
        "geo": geo,
        "url": url,
    }


def _collect_environments(
    cred: Any,
    telemetry_out: list[dict[str, Any]] | None,
    *,
    transport: httpx.BaseTransport | None = None,
    sleep: Callable[[float], None] = time.sleep,
    collector_errors: list[dict[str, str]] | None = None,
) -> tuple[list[dict[str, str]], str, str]:
    """List Power Platform environments using `https://api.powerplatform.com/.default`.

    Unverified against a live tenant (preview api-version 2024-10-01).
    Requires Power Platform RBAC "Power Platform reader" at `/tenants/{tenantId}`.
    """
    t0 = time.perf_counter()
    api_name = "powerplatform/environmentmanagement/environments"
    token = get_bearer_token(cred, POWER_PLATFORM_SCOPE)
    if not token:
        note = "rbac_required: could not acquire https://api.powerplatform.com/.default token"
        record_telemetry(
            telemetry_out,
            stage=STAGE,
            collector=COLLECTOR_POWER_PLATFORM,
            api_or_table=api_name,
            api_version=POWER_PLATFORM_API_VERSION,
            status="skipped",
            start_ts=t0,
            note=note,
        )
        return [], "rbac_required", note

    with _ReadOnlyODataClient(token, transport=transport, sleep=sleep) as client:
        try:
            page_res = client.get_paginated(POWER_PLATFORM_ENVIRONMENTS_URL)
        except AzureRestError as exc:
            surf_status, tel_status = _status_from_error(exc)
            note = f"{surf_status}: HTTP {exc.status_code or ''} {exc.error_code}".strip()
            record_telemetry(
                telemetry_out,
                stage=STAGE,
                collector=COLLECTOR_POWER_PLATFORM,
                api_or_table=api_name,
                api_version=POWER_PLATFORM_API_VERSION,
                status=tel_status,
                start_ts=t0,
                note=note,
            )
            if surf_status == "error":
                record_collector_error(collector_errors, COLLECTOR_POWER_PLATFORM, api_name, exc)
            return [], surf_status, note

    envs: list[dict[str, str]] = []
    seen_ids: set[str] = set()
    for item in page_res.items:
        parsed = _parse_environment(item)
        if parsed is None or parsed["id"] in seen_ids:
            continue
        seen_ids.add(parsed["id"])
        envs.append(parsed)

    record_telemetry(
        telemetry_out,
        stage=STAGE,
        collector=COLLECTOR_POWER_PLATFORM,
        api_or_table=api_name,
        api_version=POWER_PLATFORM_API_VERSION,
        status="truncated" if page_res.truncated else ("ok" if envs else "empty"),
        start_ts=t0,
        row_count=len(envs),
        pages=page_res.pages,
        retries=page_res.retries,
        note=f"stopped at safety ceiling of {page_res.pages} pages" if page_res.truncated else "",
    )
    return envs, ("collected" if envs else "empty"), f"Discovered {len(envs)} Power Platform environment(s)."


# ---------------------------------------------------------------------------
# 2. Copilot Studio Agents via Dataverse (per environment)
# ---------------------------------------------------------------------------


def _parse_botcomponent(raw: dict[str, Any]) -> dict[str, Any] | None:
    """Strictly allowlist Dataverse `botcomponent` fields; NEVER retains `data` or `content`."""
    comp_id = str(raw.get("botcomponentid") or "").strip()
    comp_type = _coerce_int(raw.get("componenttype"))
    name = str(raw.get("name") or "").strip()
    schema = str(raw.get("schemaname") or "").strip()
    if not (comp_id or name or schema):
        return None
    label = (
        BOT_COMPONENT_TYPE_MAP.get(comp_type, f"Unknown ({comp_type})")
        if comp_type is not None
        else "Unknown"
    )
    return {
        "botcomponentid": comp_id,
        "componenttype": comp_type,
        "component_type_label": label,
        "name": name,
        "schemaname": schema,
        "category": str(raw.get("category") or ""),
        "statecode": _coerce_int(raw.get("statecode")),
    }


def _parse_bot(
    raw: dict[str, Any],
    env: dict[str, str],
    components: list[dict[str, Any]],
    *,
    components_status: str = "collected",
) -> dict[str, Any] | None:
    """Strictly allowlist Dataverse `bot` fields; NEVER retains `data` or `content`."""
    bot_id = str(raw.get("botid") or "").strip()
    if not bot_id:
        return None

    auth_mode = _coerce_int(raw.get("authenticationmode"))
    auth_mode_label = (
        AUTH_MODE_MAP.get(auth_mode, f"Unknown ({auth_mode})")
        if auth_mode is not None
        else "Unknown"
    )
    access_policy = _coerce_int(raw.get("accesscontrolpolicy"))
    access_policy_label = (
        ACCESS_CONTROL_POLICY_MAP.get(access_policy, f"Unknown ({access_policy})")
        if access_policy is not None
        else "Unknown"
    )
    published_on = str(raw.get("publishedon") or "").strip()
    owner_id = str(raw.get("_ownerid_value") or "").strip()

    knowledge_sources = [c for c in components if c.get("componenttype") == 16]
    custom_gpts = [c for c in components if c.get("componenttype") == 15]
    external_triggers = [c for c in components if c.get("componenttype") == 17]
    copilot_settings = [c for c in components if c.get("componenttype") == 18]

    return {
        "botid": bot_id,
        "name": str(raw.get("name") or "").strip() or str(raw.get("schemaname") or bot_id),
        "schemaname": str(raw.get("schemaname") or "").strip(),
        "language": raw.get("language"),
        "statecode": _coerce_int(raw.get("statecode")),
        "publishedon": published_on,
        "is_published": bool(published_on),
        "authenticationmode": auth_mode,
        "authentication_mode_label": auth_mode_label,
        "authenticationtrigger": _coerce_int(raw.get("authenticationtrigger")),
        "accesscontrolpolicy": access_policy,
        "access_control_policy_label": access_policy_label,
        "createdon": str(raw.get("createdon") or "").strip(),
        "modifiedon": str(raw.get("modifiedon") or "").strip(),
        "owner_id": owner_id,
        "is_unowned": not bool(owner_id),
        "runtimeprovider": raw.get("runtimeprovider"),
        "template": str(raw.get("template") or "").strip(),
        "origin": raw.get("origin"),
        "environment_id": env["id"],
        "environment_name": env["displayName"] or env["id"],
        "environment_type": env["type"],
        "environment_geo": env["geo"],
        "dataverse_url": env["url"],
        "components_status": components_status,
        "components": components,
        "knowledge_sources": knowledge_sources,
        "knowledge_sources_count": len(knowledge_sources),
        "custom_gpts_count": len(custom_gpts),
        "external_triggers_count": len(external_triggers),
        "copilot_settings_count": len(copilot_settings),
        "channels_status": "unsupported",
        "channels_note": COPILOT_CHANNELS_UNSUPPORTED_REASON,
        "generative_config_status": "unsupported",
        "generative_config_note": COPILOT_GENERATIVE_CONFIG_UNSUPPORTED_REASON,
    }


def _collect_environment_bots(
    cred: Any,
    env: dict[str, str],
    telemetry_out: list[dict[str, Any]] | None,
    *,
    transport: httpx.BaseTransport | None = None,
    sleep: Callable[[float], None] = time.sleep,
    collector_errors: list[dict[str, str]] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Query Dataverse `bots` and `botcomponents` for one environment (isolated per environment).

    Unverified against a live tenant. Uses a dedicated bearer token scoped to
    `{url}/.default` and a dedicated `httpx.Client`.
    """
    env_id = env["id"]
    env_label = env["displayName"] or env_id
    base_url = env["url"].strip().rstrip("/")
    api_bots = "dataverse/bots"
    api_comps = "dataverse/botcomponents"

    if not base_url or not _is_valid_https_url(base_url):
        note = "unsupported: environment has no HTTPS Dataverse URL provisioned"
        record_telemetry(
            telemetry_out,
            stage=STAGE,
            collector=COLLECTOR_COPILOT_STUDIO,
            api_or_table=api_bots,
            api_version=DATAVERSE_API_VERSION,
            status="skipped",
            start_ts=time.perf_counter(),
            note=f"{env_label}: {note}",
        )
        return [], {"status": "unsupported", "bots_count": 0, "note": note}

    scope = f"{base_url}/.default"
    t0 = time.perf_counter()
    token = get_bearer_token(cred, scope)
    if not token:
        note = (
            "rbac_required: could not acquire Dataverse token; register a read-only "
            "application user per environment (read on bot, botcomponent, connectionreference, workflow)."
        )
        record_telemetry(
            telemetry_out,
            stage=STAGE,
            collector=COLLECTOR_COPILOT_STUDIO,
            api_or_table=api_bots,
            api_version=DATAVERSE_API_VERSION,
            status="skipped",
            start_ts=t0,
            note=f"{env_label}: rbac_required (token unavailable)",
        )
        return [], {"status": "rbac_required", "bots_count": 0, "note": note}

    bots_select = ",".join(BOT_SELECT_FIELDS)
    comps_select = ",".join(BOTCOMPONENT_SELECT_FIELDS)
    bots_url = f"{base_url}/api/data/{DATAVERSE_API_VERSION}/bots?$select={bots_select}"

    bots_out: list[dict[str, Any]] = []
    with _ReadOnlyODataClient(
        token,
        transport=transport,
        sleep=sleep,
        extra_headers={"OData-MaxVersion": "4.0", "OData-Version": "4.0"},
    ) as client:
        try:
            bots_page = client.get_paginated(bots_url)
        except AzureRestError as exc:
            surf_status, tel_status = _status_from_error(exc)
            note = f"{env_label}: {surf_status} HTTP {exc.status_code or ''} {exc.error_code}".strip()
            record_telemetry(
                telemetry_out,
                stage=STAGE,
                collector=COLLECTOR_COPILOT_STUDIO,
                api_or_table=api_bots,
                api_version=DATAVERSE_API_VERSION,
                status=tel_status,
                start_ts=t0,
                note=note,
            )
            if surf_status == "error":
                record_collector_error(collector_errors, COLLECTOR_COPILOT_STUDIO, env_id, exc)
            return [], {
                "status": surf_status,
                "http_status": exc.status_code,
                "bots_count": 0,
                "note": note,
            }

        record_telemetry(
            telemetry_out,
            stage=STAGE,
            collector=COLLECTOR_COPILOT_STUDIO,
            api_or_table=api_bots,
            api_version=DATAVERSE_API_VERSION,
            status="truncated" if bots_page.truncated else ("ok" if bots_page.items else "empty"),
            start_ts=t0,
            row_count=len(bots_page.items),
            pages=bots_page.pages,
            retries=bots_page.retries,
            note=f"env={env_label}",
        )

        total_components = 0
        comp_t0 = time.perf_counter()
        comp_errors = 0
        for raw_bot in bots_page.items:
            bot_id = str(raw_bot.get("botid") or "").strip()
            if not bot_id:
                continue
            components: list[dict[str, Any]] = []
            comp_status = "empty"
            if _SAFE_BOTID_RE.match(bot_id):
                comp_url = (
                    f"{base_url}/api/data/{DATAVERSE_API_VERSION}/botcomponents"
                    f"?$filter=_parentbotid_value eq {bot_id}&$select={comps_select}"
                )
                try:
                    comp_page = client.get_paginated(comp_url)
                    for raw_comp in comp_page.items:
                        parsed_comp = _parse_botcomponent(raw_comp)
                        if parsed_comp is not None:
                            components.append(parsed_comp)
                    comp_status = "collected" if components else "empty"
                    total_components += len(components)
                except AzureRestError as exc:
                    comp_status, _ = _status_from_error(exc)
                    comp_errors += 1
                    if comp_status == "error":
                        record_collector_error(
                            collector_errors, COLLECTOR_COPILOT_STUDIO, f"{env_id}/bot/{bot_id}", exc
                        )
            else:
                comp_status = "skipped"

            parsed_bot = _parse_bot(raw_bot, env, components, components_status=comp_status)
            if parsed_bot is not None:
                bots_out.append(parsed_bot)

        if bots_out:
            record_telemetry(
                telemetry_out,
                stage=STAGE,
                collector=COLLECTOR_COPILOT_STUDIO,
                api_or_table=api_comps,
                api_version=DATAVERSE_API_VERSION,
                status="ok" if total_components else ("error" if comp_errors else "empty"),
                start_ts=comp_t0,
                row_count=total_components,
                note=f"env={env_label}, bots={len(bots_out)}" + (f", errors={comp_errors}" if comp_errors else ""),
            )

    return bots_out, {
        "status": "collected" if bots_out else "empty",
        "bots_count": len(bots_out),
        "note": f"Collected {len(bots_out)} Copilot Studio bot(s) from {env_label}.",
    }


# ---------------------------------------------------------------------------
# 3. Agent 365 / M365 Copilot Agents (Microsoft Graph)
# ---------------------------------------------------------------------------


def _reusable_entra_agent_identities(
    entra_identity: dict[str, Any] | None,
    telemetry_out: list[dict[str, Any]] | None,
) -> list[dict[str, Any]] | None:
    """Return already-collected Entra Agent IDs if `collect_entra_identity_posture` ran cleanly.

    Avoids issuing a duplicate Graph `/servicePrincipals/microsoft.graph.agentIdentity`
    request when `CONNECTOR_ENABLE_GRAPH_IDENTITY=1` already queried the tenant in
    the same scan.
    """
    if not isinstance(entra_identity, dict) or entra_identity.get("status") != "collected":
        return None
    existing = entra_identity.get("agent_identities")
    if isinstance(existing, list) and existing:
        return [dict(item) for item in existing if isinstance(item, dict) and item.get("id")]
    if telemetry_out:
        already_queried_ok = any(
            t.get("collector") == azure_optional.COLLECTOR_ENTRA
            and t.get("api_or_table") == "graph/servicePrincipals/microsoft.graph.agentIdentity"
            and t.get("status") in ("ok", "empty")
            for t in telemetry_out
        )
        if already_queried_ok:
            return []
    return None


def _parse_catalog_package(raw: dict[str, Any]) -> dict[str, Any] | None:
    """Strictly allowlist Agent 365 catalog package fields (metadata only)."""
    pkg_id = str(raw.get("id") or "").strip()
    if not pkg_id:
        return None
    elem_types = raw.get("elementTypes")
    return {
        "id": pkg_id,
        "displayName": str(raw.get("displayName") or pkg_id),
        "type": str(raw.get("type") or ""),
        "isBlocked": bool(raw.get("isBlocked", False)),
        "publisher": str(raw.get("publisher") or ""),
        "availableTo": str(raw.get("availableTo") or ""),
        "deployedTo": str(raw.get("deployedTo") or ""),
        "elementTypes": [str(e) for e in elem_types] if isinstance(elem_types, list) else [],
        "platform": str(raw.get("platform") or ""),
        "agentIdentityId": str(raw.get("agentIdentityId") or "").strip(),
        "lastModifiedDateTime": str(raw.get("lastModifiedDateTime") or ""),
    }


def _parse_blueprint(raw: dict[str, Any]) -> dict[str, Any] | None:
    """Allowlist Entra `microsoft.graph.agentIdentityBlueprint` metadata (never credentials)."""
    bp_id = str(raw.get("id") or "").strip()
    if not bp_id:
        return None
    return {
        "id": bp_id,
        "app_id": str(raw.get("appId") or ""),
        "display_name": str(raw.get("displayName") or bp_id),
        "sign_in_audience": str(raw.get("signInAudience") or ""),
        "tags": [str(t) for t in (raw.get("tags") or [])],
        "created_at": str(raw.get("createdDateTime") or ""),
    }


def _parse_agent_instance(raw: dict[str, Any]) -> dict[str, Any] | None:
    """Allowlist beta `agentRegistry/agentInstances` metadata (never prompt/content)."""
    inst_id = str(raw.get("id") or "").strip()
    if not inst_id:
        return None
    owners = raw.get("ownerIds")
    return {
        "id": inst_id,
        "displayName": str(raw.get("displayName") or inst_id),
        "originatingStore": str(raw.get("originatingStore") or ""),
        "agentIdentityId": str(raw.get("agentIdentityId") or "").strip(),
        "agentIdentityBlueprintId": str(raw.get("agentIdentityBlueprintId") or "").strip(),
        "ownerIds": [str(o) for o in owners] if isinstance(owners, list) else [],
        "url": str(raw.get("url") or ""),
        "createdDateTime": str(raw.get("createdDateTime") or ""),
        "lastModifiedDateTime": str(raw.get("lastModifiedDateTime") or ""),
    }


def _empty_agent365(status: str, note: str) -> dict[str, Any]:
    return {
        "status": status,
        "endpoint_status": {},
        "catalog_packages": [],
        "agent_identities": [],
        "agent_identity_blueprints": [],
        "agent_instances": [],
        "agents": [],
        "note": note,
    }


def _collect_agent365(
    cred: Any,
    telemetry_out: list[dict[str, Any]] | None,
    *,
    entra_identity: dict[str, Any] | None = None,
    transport: httpx.BaseTransport | None = None,
    sleep: Callable[[float], None] = time.sleep,
    collector_errors: list[dict[str, str]] | None = None,
) -> dict[str, Any]:
    """Collect Agent 365 / M365 Copilot agents from Microsoft Graph (separate Graph token/client).

    Unverified against a live tenant. Each Graph endpoint is isolated independently:
    - `/v1.0/copilot/admin/catalog/packages` (`CopilotPackages.Read.All`)
    - `/v1.0/servicePrincipals/microsoft.graph.agentIdentity` (`AgentIdentity.Read.All`,
      reuses `entra_identity` when already collected or calls `azure_optional.fetch_graph_agent_identities`)
    - `/v1.0/applications/microsoft.graph.agentIdentityBlueprint` (`AgentIdentityBlueprint.Read.All`)
    - `/beta/agentRegistry/agentInstances` (`AgentInstance.Read.All`; unstable/marked for replacement)
    """
    t0 = time.perf_counter()
    graph_token = get_bearer_token(cred, GRAPH_SCOPE)
    if not graph_token:
        reused = _reusable_entra_agent_identities(entra_identity, telemetry_out)
        note = "rbac_required: could not acquire https://graph.microsoft.com/.default token"
        record_telemetry(
            telemetry_out,
            stage=STAGE,
            collector=COLLECTOR_AGENT365,
            api_or_table="graph/copilot/admin/catalog/packages",
            api_version="v1.0",
            status="skipped",
            start_ts=t0,
            note=note,
        )
        if reused:
            agents_only = _join_agent365_records([], reused, [], [])
            return {
                "status": "collected",
                "endpoint_status": {
                    "catalog_packages": "rbac_required",
                    "agent_identities": "reused_from_entra_identity",
                    "agent_identity_blueprints": "rbac_required",
                    "agent_instances_beta": "rbac_required",
                },
                "catalog_packages": [],
                "agent_identities": reused,
                "agent_identity_blueprints": [],
                "agent_instances": [],
                "agents": agents_only,
                "note": "Reused Entra Agent IDs from entra_graph_identity; Graph token unavailable for catalog/blueprints.",
            }
        return _empty_agent365("rbac_required", note)

    endpoint_status: dict[str, str] = {}
    catalog_packages: list[dict[str, Any]] = []
    agent_identities: list[dict[str, Any]] = []
    blueprints: list[dict[str, Any]] = []
    agent_instances: list[dict[str, Any]] = []

    with AzureRestClient(graph_token, transport=transport, sleep=sleep) as graph_client:
        # 3a. Copilot Admin Catalog Packages (CopilotPackages.Read.All; needs Agent 365 licence)
        try:
            raw_pkgs = paginated_with_telemetry(
                graph_client,
                GRAPH_COPILOT_PACKAGES_URL,
                telemetry_out=telemetry_out,
                stage=STAGE,
                collector=COLLECTOR_AGENT365,
                api_or_table="graph/copilot/admin/catalog/packages",
                api_version="v1.0",
            ).items
            for raw_pkg in raw_pkgs:
                parsed = _parse_catalog_package(raw_pkg)
                if parsed is not None:
                    catalog_packages.append(parsed)
            endpoint_status["catalog_packages"] = "collected" if catalog_packages else "empty"
        except AzureRestError as exc:
            surf_status, _ = _status_from_error(exc)
            endpoint_status["catalog_packages"] = surf_status
            if surf_status in ("rbac_required", "unsupported"):
                _tag_last_telemetry_note(telemetry_out, surf_status)
            if surf_status == "error":
                record_collector_error(
                    collector_errors, COLLECTOR_AGENT365, "graph/copilot/admin/catalog/packages", exc
                )

        # 3b. Entra Agent Identities (max 100/page on v1.0; reuse entra_identity if already collected)
        reused = _reusable_entra_agent_identities(entra_identity, telemetry_out)
        if reused is not None:
            agent_identities = reused
            endpoint_status["agent_identities"] = "reused_from_entra_identity"
            record_telemetry(
                telemetry_out,
                stage=STAGE,
                collector=COLLECTOR_AGENT365,
                api_or_table="graph/servicePrincipals/microsoft.graph.agentIdentity",
                api_version="v1.0",
                status="skipped",
                start_ts=time.perf_counter(),
                row_count=len(agent_identities),
                note="reused from entra_graph_identity (no duplicate Graph call)",
            )
        else:
            agent_identities, ai_status = azure_optional.fetch_graph_agent_identities(
                graph_client,
                telemetry_out,
                collector=COLLECTOR_AGENT365,
                api_version="v1.0",
                page_size=100,
                collector_errors=collector_errors,
            )
            endpoint_status["agent_identities"] = ai_status
            if ai_status in ("rbac_required", "unsupported"):
                _tag_last_telemetry_note(telemetry_out, ai_status)

        # 3c. Agent Identity Blueprints (AgentIdentityBlueprint.Read.All)
        try:
            raw_bps = paginated_with_telemetry(
                graph_client,
                GRAPH_AGENT_BLUEPRINTS_URL,
                telemetry_out=telemetry_out,
                stage=STAGE,
                collector=COLLECTOR_AGENT365,
                api_or_table="graph/applications/microsoft.graph.agentIdentityBlueprint",
                api_version="v1.0",
            ).items
            for raw_bp in raw_bps:
                parsed_bp = _parse_blueprint(raw_bp)
                if parsed_bp is not None:
                    blueprints.append(parsed_bp)
            endpoint_status["agent_identity_blueprints"] = "collected" if blueprints else "empty"
        except AzureRestError as exc:
            surf_status, _ = _status_from_error(exc)
            endpoint_status["agent_identity_blueprints"] = surf_status
            if surf_status in ("rbac_required", "unsupported"):
                _tag_last_telemetry_note(telemetry_out, surf_status)
            if surf_status == "error":
                record_collector_error(
                    collector_errors,
                    COLLECTOR_AGENT365,
                    "graph/applications/microsoft.graph.agentIdentityBlueprint",
                    exc,
                )

        # 3d. Optional & unstable beta Agent Instances (marked for replacement; isolate 404/403/errors)
        try:
            raw_insts = paginated_with_telemetry(
                graph_client,
                GRAPH_AGENT_INSTANCES_BETA_URL,
                telemetry_out=telemetry_out,
                stage=STAGE,
                collector=COLLECTOR_AGENT365,
                api_or_table="graph/beta/agentRegistry/agentInstances",
                api_version="beta",
            ).items
            for raw_inst in raw_insts:
                parsed_inst = _parse_agent_instance(raw_inst)
                if parsed_inst is not None:
                    agent_instances.append(parsed_inst)
            endpoint_status["agent_instances_beta"] = "collected" if agent_instances else "empty"
        except AzureRestError as exc:
            surf_status, _ = _status_from_error(exc)
            # 400/404 on unstable beta endpoint are expected -> unsupported, never collector_errors
            if exc.status_code in (400, 404):
                surf_status = "unsupported"
            endpoint_status["agent_instances_beta"] = surf_status
            if surf_status in ("rbac_required", "unsupported"):
                _tag_last_telemetry_note(telemetry_out, surf_status)
            if surf_status == "error":
                record_collector_error(
                    collector_errors, COLLECTOR_AGENT365, "graph/beta/agentRegistry/agentInstances", exc
                )

    joined_agents = _join_agent365_records(catalog_packages, agent_identities, blueprints, agent_instances)

    statuses = set(endpoint_status.values())
    if statuses & {"collected", "empty", "reused_from_entra_identity"}:
        overall = "collected"
    elif statuses <= {"rbac_required"}:
        overall = "rbac_required"
    elif statuses <= {"unsupported", "rbac_required"} and "unsupported" in statuses:
        overall = "unsupported"
    else:
        overall = "error"

    return {
        "status": overall,
        "endpoint_status": endpoint_status,
        "catalog_packages": catalog_packages,
        "agent_identities": agent_identities,
        "agent_identity_blueprints": blueprints,
        "agent_instances": agent_instances,
        "agents": joined_agents,
        "note": (
            f"Agent 365 Graph discovery: {len(catalog_packages)} catalog package(s), "
            f"{len(agent_identities)} agent identit(ies), {len(blueprints)} blueprint(s), "
            f"{len(agent_instances)} beta instance(s)."
        ),
    }


def _join_agent365_records(
    catalog_packages: list[dict[str, Any]],
    agent_identities: list[dict[str, Any]],
    blueprints: list[dict[str, Any]],
    agent_instances: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Join Agent 365 catalog packages to Entra agent identities (`agentIdentityId` -> `agentIdentity.id`)."""
    identity_by_id = {str(a.get("id") or ""): a for a in agent_identities if a.get("id")}
    blueprint_by_id: dict[str, dict[str, Any]] = {}
    for bp in blueprints:
        if bp.get("id"):
            blueprint_by_id[str(bp["id"])] = bp
        if bp.get("app_id"):
            blueprint_by_id[str(bp["app_id"])] = bp
    instance_by_identity = {
        str(inst.get("agentIdentityId") or ""): inst
        for inst in agent_instances
        if inst.get("agentIdentityId")
    }

    joined: list[dict[str, Any]] = []
    matched_identity_ids: set[str] = set()

    for pkg in catalog_packages:
        aid = str(pkg.get("agentIdentityId") or "").strip()
        identity = identity_by_id.get(aid) if aid else None
        if identity is not None:
            matched_identity_ids.add(aid)
        inst = instance_by_identity.get(aid) if aid else None

        bp_key = ""
        if identity is not None:
            bp_key = str(identity.get("agent_identity_blueprint_id") or identity.get("app_id") or "").strip()
        if not bp_key and inst is not None:
            bp_key = str(inst.get("agentIdentityBlueprintId") or "").strip()
        blueprint = blueprint_by_id.get(bp_key) if bp_key else None

        joined.append(
            {
                **pkg,
                "source": "agent365_catalog",
                "identity_matched": identity is not None,
                "agent_identity": identity,
                "agent_identity_blueprint": blueprint,
                "agent_instance": inst,
            }
        )

    # Include standalone Entra agent identities not referenced by any catalog package.
    for aid, identity in identity_by_id.items():
        if aid in matched_identity_ids:
            continue
        inst = instance_by_identity.get(aid)
        bp_key = str(identity.get("agent_identity_blueprint_id") or identity.get("app_id") or "").strip()
        if not bp_key and inst is not None:
            bp_key = str(inst.get("agentIdentityBlueprintId") or "").strip()
        blueprint = blueprint_by_id.get(bp_key) if bp_key else None
        joined.append(
            {
                "id": aid,
                "displayName": str(identity.get("display_name") or aid),
                "type": str(identity.get("service_principal_type") or "AgentIdentity"),
                "isBlocked": not bool(identity.get("account_enabled", True)),
                "publisher": "",
                "availableTo": "",
                "deployedTo": "",
                "elementTypes": [],
                "platform": "entra_agent_id",
                "agentIdentityId": aid,
                "lastModifiedDateTime": str(identity.get("created_at") or ""),
                "source": "entra_agent_identity",
                "identity_matched": True,
                "agent_identity": identity,
                "agent_identity_blueprint": blueprint,
                "agent_instance": inst,
            }
        )

    return joined


# ---------------------------------------------------------------------------
# Public Entry Point
# ---------------------------------------------------------------------------


def collect_power_platform_posture(
    cred: Any,
    tenant_id: str,
    telemetry_out: list[dict[str, Any]] | None = None,
    *,
    entra_identity: dict[str, Any] | None = None,
    transport: httpx.BaseTransport | None = None,
    sleep: Callable[[float], None] = time.sleep,
    collector_errors: list[dict[str, str]] | None = None,
) -> dict[str, Any]:
    """Collect Power Platform environments, Copilot Studio bots, and Agent 365 agents when opted in.

    Strictly read-only (GET only). Off by default unless `CONNECTOR_ENABLE_POWER_PLATFORM=1`.
    Each audience (Power Platform, each Dataverse environment, Microsoft Graph) acquires
    its own bearer token and uses a separate `httpx.Client`.
    """
    api_summary = "powerplatform/environments+dataverse/bots+graph/agent365"
    if not is_power_platform_enabled():
        note = (
            f"disabled_by_default (set {ENV_POWER_PLATFORM}=1 with Power Platform reader, "
            "Dataverse read-only app user, and Graph CopilotPackages.Read.All / AgentIdentity.Read.All)"
        )
        record_telemetry(
            telemetry_out,
            stage=STAGE,
            collector=COLLECTOR_POWER_PLATFORM,
            api_or_table=api_summary,
            api_version=POWER_PLATFORM_API_VERSION,
            status="skipped",
            start_ts=time.perf_counter(),
            note=note,
        )
        return {
            "status": "disabled_by_default",
            "env_var": ENV_POWER_PLATFORM,
            "tenant_id": tenant_id,
            "environments_status": "disabled_by_default",
            "environments": [],
            "environment_status": {},
            "copilot_studio_agents": [],
            "agent365": _empty_agent365("disabled_by_default", note),
            "power_automate": _power_automate_record(),
            "unsupported_surfaces": _unsupported_surfaces(),
            "note": (
                f"Set {ENV_POWER_PLATFORM}=1 to discover Power Platform environments, "
                "Copilot Studio bots, and Agent 365 / M365 Copilot agents."
            ),
        }

    # 1. Power Platform Environments
    environments, env_status, env_note = _collect_environments(
        cred, telemetry_out, transport=transport, sleep=sleep, collector_errors=collector_errors
    )

    # 2. Per-environment Copilot Studio bots + botcomponents (403/404 isolated per environment)
    copilot_agents: list[dict[str, Any]] = []
    environment_status: dict[str, dict[str, Any]] = {}
    for env in environments:
        env_bots, per_env_stat = _collect_environment_bots(
            cred, env, telemetry_out, transport=transport, sleep=sleep, collector_errors=collector_errors
        )
        environment_status[env["id"]] = per_env_stat
        copilot_agents.extend(env_bots)

    # Explicitly record undocumented Copilot Studio schema gaps in telemetry
    record_telemetry(
        telemetry_out,
        stage=STAGE,
        collector=COLLECTOR_COPILOT_STUDIO,
        api_or_table="dataverse/copilot_channels+generative_config",
        api_version="unsupported",
        status="skipped",
        start_ts=time.perf_counter(),
        note="unsupported: Copilot Studio channels and generative config schemas are undocumented",
    )

    # 3. Agent 365 / M365 Copilot Agents (Graph)
    agent365 = _collect_agent365(
        cred,
        telemetry_out,
        entra_identity=entra_identity,
        transport=transport,
        sleep=sleep,
        collector_errors=collector_errors,
    )

    # 4. Power Automate Flows: explicitly skipped as unsupported (zero HTTP calls)
    record_telemetry(
        telemetry_out,
        stage=STAGE,
        collector=COLLECTOR_POWER_AUTOMATE,
        api_or_table="powerautomate/flows",
        api_version="unsupported",
        status="skipped",
        start_ts=time.perf_counter(),
        note=f"unsupported: {POWER_AUTOMATE_UNSUPPORTED_REASON}",
    )

    surface_statuses = {env_status, str(agent365.get("status") or "")}
    if surface_statuses & {"collected", "empty"}:
        overall_status = "collected"
    elif surface_statuses <= {"rbac_required"}:
        overall_status = "rbac_required"
    elif "unsupported" in surface_statuses and surface_statuses <= {"unsupported", "rbac_required"}:
        overall_status = "unsupported"
    else:
        overall_status = "error"

    return {
        "status": overall_status,
        "env_var": ENV_POWER_PLATFORM,
        "tenant_id": tenant_id,
        "environments_status": env_status,
        "environments": environments,
        "environment_status": environment_status,
        "copilot_studio_agents": copilot_agents,
        "agent365": agent365,
        "power_automate": _power_automate_record(),
        "unsupported_surfaces": _unsupported_surfaces(),
        "note": (
            f"{env_note} Discovered {len(copilot_agents)} Copilot Studio agent(s) and "
            f"{len(agent365.get('agents') or [])} Agent 365 / M365 agent(s). "
            "Power Automate flows skipped (unsupported)."
        ),
    }


# ---------------------------------------------------------------------------
# Workload Mapping (Correlator Integration)
# ---------------------------------------------------------------------------


def _safe_slug(value: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9_-]+", "-", str(value or "").strip()).strip("-").lower()
    return cleaned[:48] or "agent"


def _claim_id(base_id: str, used_ids: set[str]) -> str:
    candidate = base_id
    idx = 2
    while candidate in used_ids:
        candidate = f"{base_id}-{idx}"
        idx += 1
    used_ids.add(candidate)
    return candidate


def build_power_platform_workloads(
    power_platform_data: dict[str, Any] | None,
    *,
    used_ids: set[str] | None = None,
) -> list[DiscoveredWorkload]:
    """Map discovered Copilot Studio and Agent 365 agents into `DiscoveredWorkload` items.

    - Copilot Studio agents -> `service_kind="copilot_studio"` (normalizes to `asset_type="bot_service"`).
    - Agent 365 / M365 agents -> `service_kind="m365_agent"` (normalizes to `asset_type="workflow_agent"`).
    """
    if not isinstance(power_platform_data, dict):
        return []
    if power_platform_data.get("status") == "disabled_by_default":
        return []

    claimed = used_ids if used_ids is not None else set()
    tenant_id = str(power_platform_data.get("tenant_id") or "").strip()
    tenant_prefix = f"/tenants/{tenant_id}" if tenant_id else ""
    workloads: list[DiscoveredWorkload] = []

    # 1. Copilot Studio bots
    for bot in power_platform_data.get("copilot_studio_agents") or []:
        if not isinstance(bot, dict):
            continue
        bot_id = str(bot.get("botid") or "").strip()
        if not bot_id:
            continue
        env_id = str(bot.get("environment_id") or "default").strip()
        name = str(bot.get("name") or bot.get("schemaname") or bot_id)
        wl_id = _claim_id(f"copilot-studio-{_safe_slug(name)}-{_safe_slug(bot_id)[:12]}", claimed)
        rid = f"{tenant_prefix}/providers/Microsoft.PowerPlatform/environments/{env_id}/bots/{bot_id}"
        is_orphaned_published = bool(bot.get("publishedon")) and not bool(bot.get("owner_id"))
        raw_meta = {
            **bot,
            "created_at": str(bot.get("createdon") or ""),
            "updated_at": str(bot.get("modifiedon") or ""),
            "created_by": str(bot.get("owner_id") or ""),
            "endpoint": str(bot.get("dataverse_url") or ""),
        }
        workloads.append(
            DiscoveredWorkload(
                id=wl_id,
                name=name,
                resource_id=rid,
                resource_type="microsoft.powerplatform/environments/bots",
                location=str(bot.get("environment_geo") or "global"),
                workload_kind="SINGLE_AGENT",
                cloud="azure",
                is_agent=True,
                is_multi_agent=False,
                is_native_azure_ai=True,
                is_shadow_ai=is_orphaned_published,
                discovery_sources=[
                    "Power Platform Environments API",
                    "Dataverse Copilot Studio API",
                ],
                models=[],
                providers=["microsoft.copilot_studio"],
                tools_observed=[],
                app_insights_enabled=True,
                service_kind="copilot_studio",
                service_category="copilot_studio",
                raw_evidence={"power_platform_agent": raw_meta},
            )
        )

    # 2. Agent 365 / M365 Copilot agents
    agent365 = power_platform_data.get("agent365")
    agents_list = agent365.get("agents") if isinstance(agent365, dict) else []
    for ag in agents_list or []:
        if not isinstance(ag, dict):
            continue
        ag_id = str(ag.get("id") or "").strip()
        if not ag_id:
            continue
        name = str(ag.get("displayName") or ag_id)
        wl_id = _claim_id(f"m365-agent-{_safe_slug(name)}-{_safe_slug(ag_id)[:12]}", claimed)
        rid = f"{tenant_prefix}/providers/Microsoft.Graph/copilot/agents/{ag_id}"
        sources = ["Microsoft Graph Agent 365 API"]
        if ag.get("identity_matched") or ag.get("source") == "entra_agent_identity":
            sources.append("Entra Agent Identity")
        raw_identity = ag.get("agent_identity")
        identity: dict[str, Any] = raw_identity if isinstance(raw_identity, dict) else {}
        raw_meta = {
            **ag,
            "created_at": str(identity.get("created_at") or ag.get("lastModifiedDateTime") or ""),
            "updated_at": str(ag.get("lastModifiedDateTime") or ""),
            "created_by": str(ag.get("publisher") or ""),
        }
        workloads.append(
            DiscoveredWorkload(
                id=wl_id,
                name=name,
                resource_id=rid,
                resource_type="microsoft.graph/copilot/agents",
                location="global",
                workload_kind="SINGLE_AGENT",
                cloud="azure",
                is_agent=True,
                is_multi_agent=False,
                is_native_azure_ai=True,
                is_shadow_ai=False,
                discovery_sources=sources,
                models=[],
                providers=["microsoft.agent365"],
                tools_observed=[],
                app_insights_enabled=True,
                service_kind="m365_agent",
                service_category="m365_agent",
                raw_evidence={"power_platform_agent": raw_meta},
            )
        )

    return workloads
