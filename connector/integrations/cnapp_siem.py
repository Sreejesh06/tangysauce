"""
Pluggable CNAPP / SIEM adapter (read-only inbound data; no vendor lock-in).

CNAPP side: import an inventory export (JSON file or a generic HTTPS JSON API) and cross-check it against what this
connector discovered live: `cnapp_only` (the connector may have a coverage gap) vs `connector_only` (the CNAPP may).
SIEM side: ingest Bedrock invocation-log, AgentCore trace and VPC / DNS / Network Firewall records, keeping ONLY a
whitelist of metadata fields (prompt / completion bodies are dropped at the door). Then `verify_telemetry_controls`
checks that logging / tracing / data capture / model approval are still ON, and distinguishes "configured but silent".

Adapters are registered by name (`register_adapter`) so a vendor-specific one can be added without touching this file.
HTTP adapters: HTTPS only, no redirects, size/time capped, token from the environment only and never logged.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Protocol
from urllib.parse import urlparse

import httpx

try:
    from redactor import sanitize_evidence_payload
except ImportError:  # pragma: no cover
    from ..redactor import sanitize_evidence_payload

MAX_BYTES = 5 * 1024 * 1024
MAX_RECORDS = 20000
KIND_ALIASES = {
    "lambda": "lambda_function", "function": "lambda_function", "lambda_function": "lambda_function",
    "sagemaker_endpoint": "sagemaker_endpoint", "endpoint": "sagemaker_endpoint",
    "sagemaker_notebook": "sagemaker_notebook", "notebook": "sagemaker_notebook",
    "bedrock_agent": "bedrock_agent", "agent": "bedrock_agent",
    "agentcore_runtime": "agentcore_runtime", "agentcore": "agentcore_runtime",
    "cloud_run_service": "cloud_run_service", "cloud_run": "cloud_run_service",
    "cloud_function": "cloud_function",
    "vertex_endpoint": "vertex_endpoint", "vertex_model": "vertex_model",
    "vertex_reasoning_engine": "vertex_reasoning_engine", "reasoning_engine": "vertex_reasoning_engine",
    "discovery_engine": "discovery_engine", "discovery_agent": "discovery_agent",
    "discovery_data_store": "discovery_data_store",
}
# Whitelisted SIEM fields per category. Anything else (notably prompt / completion text) is discarded.
SIEM_FIELDS: dict[str, tuple[str, ...]] = {
    "bedrock_invocation": ("timestamp", "modelId", "accountId", "region", "requestId", "operation", "identity_arn", "inputTokenCount", "outputTokenCount"),
    "agentcore_trace": ("timestamp", "agent", "runtime", "tool", "span_id", "trace_id", "status", "duration_ms"),
    "vpc_flow": ("timestamp", "srcaddr", "dstaddr", "dstport", "protocol", "bytes", "action", "interface_id"),
    "dns": ("timestamp", "query_name", "query_type", "srcids_instance", "srcaddr", "rcode", "firewall_rule_action"),
    "nfw": ("timestamp", "dest_ip", "dest_port", "http_hostname", "tls_sni", "action", "alert_signature"),
}


class AdapterError(Exception):
    pass


class InventoryAdapter(Protocol):
    def fetch_inventory(self) -> list[dict[str, Any]]: ...


class EventAdapter(Protocol):
    def fetch_events(self, category: str) -> list[dict[str, Any]]: ...


_REGISTRY: dict[str, Callable[[dict[str, str]], Any]] = {}


def register_adapter(name: str, factory: Callable[[dict[str, str]], Any]) -> None:
    _REGISTRY[name] = factory


def _dig(obj: Any, path: str) -> Any:
    for part in [p for p in path.split(".") if p]:
        obj = obj.get(part) if isinstance(obj, dict) else None
    return obj


def normalize_inventory_item(raw: dict[str, Any], mapping: dict[str, str] | None = None) -> dict[str, Any] | None:
    m = {"id": "id", "name": "name", "kind": "type", "region": "region", "account_id": "account_id", "tags": "tags", **(mapping or {})}
    name, rid = raw.get(m["name"]), raw.get(m["id"])
    kind = KIND_ALIASES.get(str(raw.get(m["kind"]) or "").lower().replace("-", "_").replace("aws::", ""))
    if not (name or rid) or not kind:
        return None  # not an AI-relevant kind we can compare
    tags = raw.get(m["tags"])
    return {"kind": kind, "name": str(name or str(rid).rsplit("/", 1)[-1]), "id": str(rid or ""), "region": str(raw.get(m["region"]) or ""),
            "account_id": str(raw.get(m["account_id"]) or ""), "tags": tags if isinstance(tags, dict) else {}}


@dataclass
class FileAdapter:
    path: str
    items_path: str = ""
    mapping: dict[str, str] | None = None

    def fetch_inventory(self) -> list[dict[str, Any]]:
        p = Path(self.path)
        if not p.is_file() or p.stat().st_size > MAX_BYTES:
            raise AdapterError("inventory file missing or too large")
        doc = json.loads(p.read_text(encoding="utf-8"))
        rows = _dig(doc, self.items_path) if self.items_path else doc
        if not isinstance(rows, list):
            raise AdapterError("inventory items path did not resolve to a list")
        return [n for r in rows[:MAX_RECORDS] if isinstance(r, dict) and (n := normalize_inventory_item(r, self.mapping))]

    def fetch_events(self, category: str) -> list[dict[str, Any]]:
        doc = json.loads(Path(self.path).read_text(encoding="utf-8"))
        rows = _dig(doc, self.items_path) if self.items_path else doc
        return [r for r in rows if isinstance(r, dict)][:MAX_RECORDS] if isinstance(rows, list) else []


@dataclass
class HttpJsonAdapter:
    url: str
    token: str = ""
    items_path: str = ""
    mapping: dict[str, str] | None = None
    timeout: float = 15.0

    def _get(self, params: dict[str, str] | None = None) -> Any:
        u = urlparse(self.url)
        if u.scheme != "https" or not u.hostname:
            raise AdapterError("adapter URL must be https")
        headers = {"Authorization": f"Bearer {self.token}"} if self.token else {}
        with httpx.Client(timeout=self.timeout, follow_redirects=False) as c:
            r = c.get(self.url, headers=headers, params=params)
        if r.status_code != 200:
            raise AdapterError(f"HTTP {r.status_code}")  # body is never echoed
        if len(r.content) > MAX_BYTES:
            raise AdapterError("response too large")
        return r.json()

    def fetch_inventory(self) -> list[dict[str, Any]]:
        rows = _dig(self._get(), self.items_path) if self.items_path else self._get()
        if not isinstance(rows, list):
            raise AdapterError("items path did not resolve to a list")
        return [n for r in rows[:MAX_RECORDS] if isinstance(r, dict) and (n := normalize_inventory_item(r, self.mapping))]

    def fetch_events(self, category: str) -> list[dict[str, Any]]:
        doc = self._get({"category": category})
        rows = _dig(doc, self.items_path) if self.items_path else doc
        return [r for r in rows if isinstance(r, dict)][:MAX_RECORDS] if isinstance(rows, list) else []


register_adapter("file", lambda c: FileAdapter(c["path"], c.get("items_path", "")))
register_adapter("http", lambda c: HttpJsonAdapter(c["url"], c.get("token", ""), c.get("items_path", "")))


def adapter_from_env(prefix: str) -> Any | None:
    """`prefix` is AWS_CNAPP or AWS_SIEM. e.g. AWS_CNAPP_ADAPTER=file, AWS_CNAPP_FILE=..., AWS_CNAPP_ITEMS_PATH=data.items"""
    name = os.getenv(f"{prefix}_ADAPTER", "").strip().lower()
    if not name:
        return None
    if name not in _REGISTRY:
        raise AdapterError(f"unknown adapter '{name}'. Registered: {sorted(_REGISTRY)}")
    return _REGISTRY[name]({"path": os.getenv(f"{prefix}_FILE", ""), "url": os.getenv(f"{prefix}_URL", ""),
                            "token": os.getenv(f"{prefix}_TOKEN", ""), "items_path": os.getenv(f"{prefix}_ITEMS_PATH", "")})


# --------------------------------------------------------------------------- CNAPP cross-check
def live_resources(aws_data: dict[str, Any]) -> list[dict[str, str]]:
    inv = aws_data.get("inventory") or {}
    sg, ac = inv.get("sagemaker") or {}, inv.get("agentcore") or {}
    out: list[dict[str, str]] = []
    for kind, rows in (("lambda_function", inv.get("lambda") or []), ("sagemaker_endpoint", sg.get("endpoints") or []), ("sagemaker_notebook", sg.get("notebooks") or []),
                       ("bedrock_agent", (inv.get("bedrock") or {}).get("agents") or []), ("agentcore_runtime", ac.get("runtimes") or [])):
        out += [{"kind": kind, "name": str(r.get("name")), "account_id": str(r.get("account_id") or aws_data.get("account_id") or ""), "region": str(r.get("region") or "")} for r in rows if r.get("name")]
    return out


def cross_check_cnapp(aws_data: dict[str, Any], cnapp: list[dict[str, Any]]) -> dict[str, Any]:
    # Only compare kinds BOTH sides can see; a CNAPP row of an uncollected kind is not a gap we can claim.
    live = live_resources(aws_data)
    lk = {(x["kind"], x["name"], x["account_id"]) for x in live}
    default_acct = str(aws_data.get("account_id") or "")
    ck = {(x["kind"], x["name"], x["account_id"] or default_acct) for x in cnapp}
    only_cnapp = sorted(ck - lk)
    only_live = sorted(lk - ck)
    return {
        "cnapp_count": len(cnapp), "live_count": len(live), "matched": len(ck & lk),
        "cnapp_only": [{"kind": k, "name": n, "account_id": a, "note": "Seen by the CNAPP but not by this connector (check permissions/region/account coverage)."} for k, n, a in only_cnapp],
        "connector_only": [{"kind": k, "name": n, "account_id": a, "note": "Seen by this connector but not in the CNAPP inventory export."} for k, n, a in only_live],
    }


# --------------------------------------------------------------------------- SIEM ingestion
def ingest_siem(records_by_category: dict[str, list[dict[str, Any]]]) -> dict[str, Any]:
    counts: dict[str, int] = {}
    by_workload: dict[str, dict[str, int]] = {}
    dests: dict[str, int] = {}
    last_seen: dict[str, str] = {}
    for cat, rows in records_by_category.items():
        allowed = SIEM_FIELDS.get(cat)
        if not allowed:
            continue
        for raw in rows:
            r = {k: raw[k] for k in allowed if k in raw}  # whitelist: bodies / prompts never pass this line
            counts[cat] = counts.get(cat, 0) + 1
            wl = str(r.get("agent") or r.get("runtime") or r.get("modelId") or "")
            if wl:
                by_workload.setdefault(wl, {}).setdefault(cat, 0)
                by_workload[wl][cat] += 1
            dst = str(r.get("http_hostname") or r.get("tls_sni") or r.get("query_name") or r.get("dstaddr") or r.get("dest_ip") or "")
            if dst and cat in ("vpc_flow", "dns", "nfw"):
                dests[dst] = dests.get(dst, 0) + 1
            ts = str(r.get("timestamp") or "")
            if ts and ts > last_seen.get(cat, ""):
                last_seen[cat] = ts
    top = sorted(dests.items(), key=lambda kv: -kv[1])[:25]
    return {"counts": counts, "by_workload": by_workload, "top_destinations": [{"destination": d, "events": n} for d, n in top], "last_seen": last_seen}


# --------------------------------------------------------------------------- telemetry assurance
def verify_telemetry_controls(aws_data: dict[str, Any], siem: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    """state: on | off | silent (configured, but the SIEM saw nothing) | unknown. `off` only when verified absent."""
    inv, net = aws_data.get("inventory") or {}, aws_data.get("network") or {}
    seen = (siem or {}).get("counts") or {}
    have_siem = siem is not None
    out: list[dict[str, Any]] = []

    def add(control: str, state: str, evidence: str, scope: str = "") -> None:
        out.append({"control": control, "scope": scope, "state": state, "evidence": evidence})

    def flowing(state: str, cat: str, evidence: str, scope: str = "", control: str = "") -> None:
        if state == "on" and have_siem and not seen.get(cat):
            add(control, "silent", f"{evidence}; but the SIEM received no {cat} records in the window.", scope)
        else:
            add(control, state, evidence, scope)

    for key, cfg in ((inv.get("bedrock") or {}).get("invocation_logging") or {}).items():
        flowing("on" if cfg.get("enabled") else "off", "bedrock_invocation", "model invocation logging " + ("enabled" if cfg.get("enabled") else "disabled"), key, "bedrock_invocation_logging")
    comp = net.get("component_states") or {}
    for name, cat, label in (("vpc_flow_logs", "vpc_flow", "vpc_flow_logs"), ("route53_resolver_logs", "dns", "dns_query_logs"), ("network_firewall_logs", "nfw", "network_firewall_logs")):
        st = (comp.get(name) or {}).get("state")
        if st is None:
            add(label, "unknown", "component not assessed")
        elif st == "unavailable":
            add(label, "off", "no logging deployed")
        else:
            flowing("on", cat, f"component state {st}", "", label)
    runtimes = (inv.get("agentcore") or {}).get("runtimes") or []
    if runtimes:
        if not have_siem:
            add("agentcore_tracing", "unknown", "AgentCore tracing configuration is not read by the connector and no SIEM is configured")
        elif seen.get("agentcore_trace"):
            add("agentcore_tracing", "on", "AgentCore trace records are arriving in the SIEM")
        else:
            add("agentcore_tracing", "silent", f"{len(runtimes)} runtime(s) deployed but no AgentCore trace records reached the SIEM.")
    for e in (inv.get("sagemaker") or {}).get("endpoints") or []:
        add("sagemaker_data_capture", "on" if e.get("data_capture_enabled") else "off", "endpoint data capture " + ("enabled" if e.get("data_capture_enabled") else "disabled"), str(e.get("name")))
    pk = (inv.get("sagemaker") or {}).get("model_packages") or []
    for m in pk:
        st = m.get("approval_status")
        add("model_approval_gate", "unknown" if st is None else ("on" if st else "off"), f"approval status: {st}" if st else "no approval status set", str(m.get("name") or m.get("arn")))
    return out


def telemetry_findings(assurance: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """`off` and `silent` become findings; `unknown` never does."""
    sev = {"off": "HIGH", "silent": "MEDIUM"}
    return [{"rule": "A23-TELEMETRY-CONTROL-" + a["state"].upper(), "severity": sev[a["state"]], "control": a["control"], "scope": a["scope"], "evidence": a["evidence"]}
            for a in assurance if a["state"] in sev]


# --------------------------------------------------------------------------- orchestration
def run_integrations(aws_data: dict[str, Any]) -> dict[str, Any] | None:
    """Run configured adapters. Returns None when nothing is configured. Failures are recorded, never raised."""
    errors: list[dict[str, str]] = []
    result: dict[str, Any] = {"cnapp": None, "siem": None, "errors": errors}
    try:
        cn = adapter_from_env("AWS_CNAPP")
        if cn is not None:
            result["cnapp"] = cross_check_cnapp(aws_data, cn.fetch_inventory())
    except Exception as exc:  # noqa: BLE001
        errors.append({"integration": "cnapp", "error": type(exc).__name__ + ": " + str(exc)[:120]})
    try:
        si = adapter_from_env("AWS_SIEM")
        if si is not None:
            result["siem"] = ingest_siem({cat: si.fetch_events(cat) for cat in SIEM_FIELDS})
    except Exception as exc:  # noqa: BLE001
        errors.append({"integration": "siem", "error": type(exc).__name__ + ": " + str(exc)[:120]})
    if result["cnapp"] is None and result["siem"] is None and not errors:
        return None
    result["telemetry_assurance"] = verify_telemetry_controls(aws_data, result["siem"])
    result["telemetry_findings"] = telemetry_findings(result["telemetry_assurance"])
    return result


# --------------------------------------------------------------------------- GCP CNAPP / SIEM (Phase D)
def gcp_live_resources(gcp_data: dict[str, Any]) -> list[dict[str, str]]:
    """Extract comparable GCP AI resource tuples for CNAPP cross-checking."""
    out: list[dict[str, str]] = []
    vertex = gcp_data.get("vertex") or {}
    de = gcp_data.get("discovery_engine") or {}
    sl = gcp_data.get("serverless") or {}
    for key, kind in (("endpoints", "vertex_endpoint"), ("models", "vertex_model"), ("reasoning_engines", "vertex_reasoning_engine")):
        for r in vertex.get(key) or []:
            out.append({"kind": kind, "name": str(r.get("name") or ""), "account_id": str(r.get("project_id") or "")})
    for key, kind in (("engines", "discovery_engine"), ("agents", "discovery_agent"), ("data_stores", "discovery_data_store")):
        for r in de.get(key) or []:
            out.append({"kind": kind, "name": str(r.get("name") or ""), "account_id": str(r.get("project_id") or "")})
    for key, kind in (("cloud_run_services", "cloud_run_service"), ("cloud_functions", "cloud_function")):
        for r in sl.get(key) or []:
            out.append({"kind": kind, "name": str(r.get("name") or ""), "account_id": str(r.get("project_id") or "")})
    return [r for r in out if r["name"]]


def cross_check_gcp_cnapp(gcp_data: dict[str, Any], cnapp: list[dict[str, Any]]) -> dict[str, Any]:
    """Cross-check live GCP AI resources against SCC/CNAPP inventory."""
    live = gcp_live_resources(gcp_data)
    default_proj = str(((gcp_data.get("project_ids") or [""])[0]) or "")
    live_keys = {(r["kind"], r["name"], r["account_id"] or default_proj) for r in live}
    cnapp_keys = {(c["kind"], c["name"], c["account_id"] or default_proj) for c in cnapp}
    return {
        "cnapp_count": len(cnapp),
        "live_count": len(live),
        "matched": sum(1 for k in live_keys if k in cnapp_keys),
        "in_live_only": [{"kind": k[0], "name": k[1], "project_id": k[2]} for k in sorted(live_keys - cnapp_keys)],
        "in_cnapp_only": [{"kind": k[0], "name": k[1], "project_id": k[2]} for k in sorted(cnapp_keys - live_keys)],
        "items": cnapp,
    }


def verify_gcp_telemetry_controls(gcp_data: dict[str, Any], siem: dict[str, Any] | None = None) -> list[dict[str, str]]:
    """Verify Vertex request-response logging, Gemini ObservabilityConfig, Data Access audit logs, and Flow/DNS logs."""
    out: list[dict[str, str]] = []
    vertex = gcp_data.get("vertex") or {}
    de = gcp_data.get("discovery_engine") or {}
    logs = gcp_data.get("logs") or {}
    net = gcp_data.get("network") or {}

    endpoints = vertex.get("endpoints") or []
    unlogged = [str(e.get("name") or "") for e in endpoints if not e.get("request_response_logging_enabled")]
    if endpoints:
        out.append({
            "control": "vertex_request_response_logging",
            "state": "off" if unlogged else "on",
            "scope": ", ".join(unlogged) if unlogged else "all endpoints",
            "evidence": f"{len(unlogged)}/{len(endpoints)} Vertex endpoints have request-response logging disabled" if unlogged else "All Vertex endpoints have request-response logging enabled",
        })

    engines = de.get("engines") or []
    if engines:
        obs_on = bool(de.get("usage_audit_logging_enabled"))
        out.append({
            "control": "gemini_observability_config",
            "state": "on" if obs_on else "off",
            "scope": f"{len(engines)} engine(s)",
            "evidence": "Gemini Enterprise ObservabilityConfig usage audit logging is enabled" if obs_on else "Gemini Enterprise ObservabilityConfig usage audit logging is disabled",
        })

    da_map = logs.get("data_access_logging_enabled") or {}
    if da_map:
        missing_da = [svc for svc, ok in da_map.items() if not ok]
        out.append({
            "control": "gcp_data_access_audit_logs",
            "state": "off" if missing_da else "on",
            "scope": ", ".join(missing_da) if missing_da else "all AI services",
            "evidence": f"Data Access audit logs disabled for: {', '.join(missing_da)}" if missing_da else "Data Access audit logs enabled",
        })

    comp = net.get("component_states") or {}
    for key, ctrl in (("vpc_flow_logs", "gcp_vpc_flow_logs"), ("cloud_dns_logs", "gcp_cloud_dns_logs")):
        st = comp.get(key) or {}
        if st:
            state = "on" if st.get("state") == "active" else ("off" if st.get("state") in ("unavailable", "not_deployed") else "silent")
            out.append({"control": ctrl, "state": state, "scope": "network", "evidence": str(st.get("note") or st.get("state") or "")})

    if siem is not None:
        counts = siem.get("counts") or {}
        if not counts.get("bedrock_invocation") and not counts.get("cloudtrail"):
            out.append({"control": "gcp_siem_event_flow", "state": "silent", "scope": "siem", "evidence": "Configured SIEM adapter returned 0 GCP AI/audit events"})
    return out


def run_gcp_integrations(gcp_data: dict[str, Any]) -> dict[str, Any] | None:
    """Run configured GCP CNAPP/SIEM adapters (`GCP_CNAPP_*`, `GCP_SIEM_*`)."""
    errors: list[dict[str, str]] = []
    result: dict[str, Any] = {"cnapp": None, "siem": None, "errors": errors}
    try:
        cn = adapter_from_env("GCP_CNAPP")
        if cn is not None:
            result["cnapp"] = cross_check_gcp_cnapp(gcp_data, cn.fetch_inventory())
    except Exception as exc:  # noqa: BLE001
        errors.append({"integration": "gcp_cnapp", "error": type(exc).__name__ + ": " + str(exc)[:120]})
    try:
        si = adapter_from_env("GCP_SIEM")
        if si is not None:
            result["siem"] = ingest_siem({cat: si.fetch_events(cat) for cat in SIEM_FIELDS})
    except Exception as exc:  # noqa: BLE001
        errors.append({"integration": "gcp_siem", "error": type(exc).__name__ + ": " + str(exc)[:120]})
    if result["cnapp"] is None and result["siem"] is None and not errors:
        return None
    result["telemetry_assurance"] = verify_gcp_telemetry_controls(gcp_data, result["siem"])
    result["telemetry_findings"] = telemetry_findings(result["telemetry_assurance"])
    return result


# --------------------------------------------------------------------------- AI-relevance alert filtering & redaction (Phase 4)
_DROPPED_ALERT_STATUSES: frozenset[str] = frozenset({"resolved", "dismissed", "closed"})
_DROPPED_INCIDENT_STATUSES: frozenset[str] = frozenset({"closed"})
_DROPPED_CLASSIFICATIONS: frozenset[str] = frozenset({"falsepositive", "false_positive"})
_ECHO_PROVIDER_NAMES: frozenset[str] = frozenset({"truvanai", "truvan ai"})
_ECHO_TABLE_MARKER = "truvanaifindings_cl"

_AI_ALERT_PREFIXES: tuple[str, ...] = ("ai.", "ai_")
_AI_PRODUCT_COMPONENTS: frozenset[str] = frozenset(
    {"ai", "aiservices", "openai", "cognitiveservices", "machinelearning", "foundry"}
)
_INHERENTLY_AI_ARM_TYPES: tuple[str, ...] = (
    "microsoft.cognitiveservices/accounts",
    "microsoft.machinelearningservices/workspaces",
    "microsoft.search/searchservices",
    "microsoft.botservice/botservices",
)
_LINKED_DEPENDENCY_ARM_TYPES: tuple[str, ...] = (
    "microsoft.app/containerapps",
    "microsoft.web/sites",
    "microsoft.containerservice/managedclusters",
    "microsoft.apimanagement/service",
    "microsoft.compute/virtualmachines",
    "microsoft.logic/workflows",
    "microsoft.storage/storageaccounts",
    "microsoft.keyvault/vaults",
)
_STRIPPED_ALERT_KEYS: frozenset[str] = frozenset(
    {
        "extendedproperties",
        "extended_properties",
        "description",
        "prompt",
        "raw_prompt",
        "system_prompt",
        "user_prompt",
        "assistant_prompt",
        "completion",
        "messages",
        "properties",
    }
)
_ENTITY_TYPE_ALIASES: dict[str, str] = {
    "azureresource": "AzureResource",
    "azure_resource": "AzureResource",
    "azure-resource": "AzureResource",
    "cloudapplication": "CloudApplication",
    "cloud_application": "CloudApplication",
    "cloud-application": "CloudApplication",
    "account": "Account",
    "host": "Host",
    "dnsresolution": "DnsResolution",
    "dns_resolution": "DnsResolution",
    "dns-resolution": "DnsResolution",
    "ip": "Ip",
    "url": "Url",
}
_ENTITY_FIELD_ALIASES: dict[str, tuple[str, ...]] = {
    "resource_id": ("ResourceId", "resourceId", "resource_id", "AzureResourceId", "azureResourceId"),
    "aad_user_id": ("AadUserId", "aadUserId", "aad_user_id"),
    "object_guid": ("ObjectGuid", "objectGuid", "object_guid"),
    "app_id": ("AppId", "appId", "app_id"),
    "host_name": ("HostName", "hostName", "host_name"),
    "domain_name": ("DomainName", "domainName", "domain_name", "DnsDomain", "dnsDomain"),
    "ip": ("Ip", "ip", "Address", "address", "IpAddress", "ipAddress"),
    "url": ("Url", "url"),
    "name": ("Name", "name", "AccountName", "accountName"),
    "azure_id": ("AzureID", "AzureId", "azureId", "azure_id"),
}


def normalize_external_alert_id(raw: Any) -> str:
    """Canonicalize external alert IDs across ARM resource IDs and LAW SystemAlertId/VendorOriginalId."""
    if raw is None:
        return ""
    text = str(raw).strip().rstrip("/")
    if not text:
        return ""
    segment = text.rsplit("/", 1)[-1].strip()
    segment = re.sub(r"^\d+_(?=.+)", "", segment)
    return segment.lower()


def _parse_json_container(raw: Any) -> Any:
    if isinstance(raw, str):
        stripped = raw.strip()
        if not stripped:
            return None
        try:
            return json.loads(stripped)
        except ValueError:
            return None
    return raw


def normalize_defender_entities(raw_entities: Any) -> list[dict[str, str]]:
    """Normalize Sentinel/Defender Entities (JSON string or list, PascalCase/camelCase) into sanitized dicts."""
    parsed = _parse_json_container(raw_entities)
    if isinstance(parsed, dict):
        items = [parsed]
    elif isinstance(parsed, list):
        items = parsed
    else:
        return []

    normalized: list[dict[str, str]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        raw_type = str(item.get("Type") or item.get("type") or "").strip()
        canon_type = _ENTITY_TYPE_ALIASES.get(raw_type.lower(), raw_type)
        entry: dict[str, str] = {}
        if canon_type:
            entry["type"] = canon_type
        for target_key, aliases in _ENTITY_FIELD_ALIASES.items():
            for alias in aliases:
                val = item.get(alias)
                if val is not None and str(val).strip():
                    entry[target_key] = str(val).strip()
                    break
        if entry:
            clean_entry, _ = sanitize_evidence_payload(entry)
            if isinstance(clean_entry, dict):
                normalized.append({str(k): str(v) for k, v in clean_entry.items() if str(v).strip()})
    return normalized


def _parse_utc_timestamp(raw: Any) -> datetime | None:
    text = str(raw or "").strip()
    if not text:
        return None
    normalized = text.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(normalized)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _contains_echo_marker(obj: Any, *, depth: int = 0) -> bool:
    if depth > 4:
        return False
    if isinstance(obj, str):
        return _ECHO_TABLE_MARKER in obj.lower()
    if isinstance(obj, dict):
        for k, v in obj.items():
            if _ECHO_TABLE_MARKER in str(k).lower() or _contains_echo_marker(v, depth=depth + 1):
                return True
    elif isinstance(obj, (list, tuple, set)):
        for item in obj:
            if _contains_echo_marker(item, depth=depth + 1):
                return True
    return False


def _is_echo_loop_record(record: dict[str, Any]) -> bool:
    for key in ("provider_name", "providerName", "vendor_name", "vendorName", "product_name", "productName", "source"):
        val = str(record.get(key) or "").strip().lower()
        if val in _ECHO_PROVIDER_NAMES:
            return True
    return _contains_echo_marker(record)


def _extract_alert_resource_ids(alert: dict[str, Any]) -> list[str]:
    """Collect deduplicated lowercased ARM/cloud resource IDs from an alert or incident."""
    candidates: list[str] = []
    props = alert.get("properties") if isinstance(alert.get("properties"), dict) else {}
    for container in (alert, props):
        for key in (
            "resource_id",
            "resourceId",
            "ResourceId",
            "_ResourceId",
            "AltResourceId",
            "associated_resource",
            "associatedResource",
        ):
            val = container.get(key)
            if isinstance(val, str) and val.strip():
                candidates.append(val.strip())
        for list_key in ("resource_ids", "resourceIds"):
            rlist = container.get(list_key)
            if isinstance(rlist, (list, tuple, set)):
                for item in rlist:
                    if isinstance(item, str) and item.strip():
                        candidates.append(item.strip())
        for idents_key in ("resource_identifiers", "resourceIdentifiers"):
            idents = container.get(idents_key)
            if isinstance(idents, list):
                for ident in idents:
                    if isinstance(ident, str) and ident.strip():
                        candidates.append(ident.strip())
                    elif isinstance(ident, dict):
                        rid = ident.get("azureResourceId") or ident.get("resourceId") or ident.get("$id")
                        if isinstance(rid, str) and rid.strip():
                            candidates.append(rid.strip())

    raw_entities = (
        alert.get("entities")
        or alert.get("Entities")
        or props.get("entities")
        or props.get("Entities")
    )
    for ent in normalize_defender_entities(raw_entities):
        for key in ("resource_id", "azure_id"):
            val = ent.get(key, "")
            if val and (key == "resource_id" or val.lower().startswith(("/subscriptions/", "/providers/"))):
                candidates.append(val)

    seen: set[str] = set()
    ordered: list[str] = []
    for cand in candidates:
        low = cand.lower()
        if low not in seen:
            seen.add(low)
            ordered.append(low)
    return ordered


def _matches_arm_type(resource_id: str, arm_types: tuple[str, ...]) -> bool:
    low = resource_id.lower()
    return any(f"/providers/{t}" in low for t in arm_types)


def _passes_ai_resource_gates(
    record: dict[str, Any],
    known_ai_resource_ids: set[str],
    linked_dependency_ids: set[str],
) -> tuple[bool, str]:
    resource_ids = _extract_alert_resource_ids(record)
    explicit_rtype = str(record.get("resource_type") or record.get("resourceType") or "").strip().lower()

    if any(_matches_arm_type(rid, _INHERENTLY_AI_ARM_TYPES) for rid in resource_ids) or any(
        explicit_rtype == t or explicit_rtype.startswith(f"{t}/") for t in _INHERENTLY_AI_ARM_TYPES
    ):
        return True, "gate_b_ai_resource_type"

    if any(rid in known_ai_resource_ids for rid in resource_ids):
        return True, "gate_c_known_ai_resource"

    for rid in resource_ids:
        if rid in linked_dependency_ids:
            if "/providers/" not in rid or _matches_arm_type(rid, _LINKED_DEPENDENCY_ARM_TYPES):
                return True, "gate_c_linked_dependency"

    return False, "dropped_non_ai"


def is_ai_relevant_alert(
    alert: dict[str, Any],
    known_ai_resource_ids: set[str],
    linked_dependency_ids: set[str] | None = None,
    *,
    lookback_hours: int = 168,
    now: datetime | None = None,
) -> tuple[bool, str]:
    """Evaluate Gate 0 (lifecycle/lookback/echo-loop) and Gates A/B/C for AI relevance."""
    status = str(alert.get("status") or "").strip().lower()
    if status in _DROPPED_ALERT_STATUSES:
        return False, f"dropped_status:{status}"

    classification = str(alert.get("classification") or "").strip().lower()
    if classification in _DROPPED_CLASSIFICATIONS:
        return False, f"dropped_classification:{classification}"

    if _is_echo_loop_record(alert):
        return False, "dropped_echo_loop"

    if lookback_hours > 0:
        ts = _parse_utc_timestamp(
            alert.get("time_generated_utc") or alert.get("timeGeneratedUtc") or alert.get("TimeGenerated")
        )
        if ts is not None:
            ref_now = now or datetime.now(timezone.utc)
            if ts < ref_now - timedelta(hours=lookback_hours):
                return False, "dropped_expired_lookback"

    alert_type = str(alert.get("alert_type") or alert.get("alertType") or "").strip().lower()
    if alert_type.startswith(_AI_ALERT_PREFIXES):
        return True, "gate_a_alert_type"

    component = str(alert.get("product_component_name") or alert.get("productComponentName") or "").strip().lower()
    if component in _AI_PRODUCT_COMPONENTS:
        return True, "gate_a_product_component"

    known_low = {str(x).strip().lower() for x in (known_ai_resource_ids or set()) if str(x).strip()}
    linked_low = {str(x).strip().lower() for x in (linked_dependency_ids or set()) if str(x).strip()}
    return _passes_ai_resource_gates(alert, known_low, linked_low)


def _extract_safe_scalar_context(alert: dict[str, Any]) -> tuple[str, str]:
    """Pull only safe scalar `application_name` and `deployment_name` before stripping extended blobs."""
    props = alert.get("properties") if isinstance(alert.get("properties"), dict) else {}
    ext_raw = (
        alert.get("extendedProperties")
        or alert.get("extended_properties")
        or alert.get("ExtendedProperties")
        or props.get("extendedProperties")
    )
    ext = _parse_json_container(ext_raw)
    ext_dict = ext if isinstance(ext, dict) else {}

    usc_raw = (
        alert.get("user_security_context")
        or alert.get("userSecurityContext")
        or ext_dict.get("user_security_context")
        or ext_dict.get("userSecurityContext")
        or ext_dict.get("UserSecurityContext")
    )
    usc = _parse_json_container(usc_raw)
    usc_dict = usc if isinstance(usc, dict) else {}

    app_name = str(
        alert.get("application_name")
        or usc_dict.get("application_name")
        or usc_dict.get("applicationName")
        or ext_dict.get("application_name")
        or ext_dict.get("applicationName")
        or ext_dict.get("ApplicationName")
        or ""
    ).strip()
    deployment_name = str(
        alert.get("deployment_name")
        or ext_dict.get("deployment_name")
        or ext_dict.get("deploymentName")
        or ext_dict.get("DeploymentName")
        or ext_dict.get("modelDeploymentName")
        or ""
    ).strip()
    return app_name, deployment_name


def _canonical_id_from_alert(alert: dict[str, Any]) -> str:
    props = alert.get("properties") if isinstance(alert.get("properties"), dict) else {}
    for raw in (
        alert.get("canonical_alert_id"),
        alert.get("system_alert_id"),
        alert.get("systemAlertId"),
        props.get("systemAlertId"),
        alert.get("vendor_original_id"),
        alert.get("vendorOriginalId"),
        alert.get("id"),
        alert.get("name"),
    ):
        cid = normalize_external_alert_id(raw)
        if cid:
            return cid
    return ""


def _strip_sensitive_alert_keys(payload: Any) -> Any:
    if isinstance(payload, dict):
        cleaned: dict[str, Any] = {}
        for k, v in payload.items():
            key_str = str(k)
            if key_str.lower() in _STRIPPED_ALERT_KEYS:
                continue
            cleaned[key_str] = _strip_sensitive_alert_keys(v)
        return cleaned
    if isinstance(payload, list):
        return [_strip_sensitive_alert_keys(item) for item in payload]
    if isinstance(payload, tuple):
        return [_strip_sensitive_alert_keys(item) for item in payload]
    return payload


def _sanitize_alert_record(raw: dict[str, Any], *, extra: dict[str, Any] | None = None) -> dict[str, Any]:
    app_name, deployment_name = _extract_safe_scalar_context(raw)
    entities = normalize_defender_entities(raw.get("entities") or raw.get("Entities"))
    resource_ids = _extract_alert_resource_ids(raw)
    stripped = _strip_sensitive_alert_keys(raw)
    cleaned: dict[str, Any] = stripped if isinstance(stripped, dict) else {}
    for k in list(cleaned):
        if k.lower() == "entities":
            cleaned.pop(k, None)
    if entities:
        cleaned["entities"] = entities
    if resource_ids:
        cleaned["resource_ids"] = resource_ids
    if app_name:
        cleaned["application_name"] = app_name
        cleaned["user_security_context"] = {"application_name": app_name}
    elif "user_security_context" in cleaned:
        cleaned.pop("user_security_context", None)
    if deployment_name:
        cleaned["deployment_name"] = deployment_name
    if extra:
        cleaned.update(extra)
    sanitized, _ = sanitize_evidence_payload(cleaned)
    return sanitized if isinstance(sanitized, dict) else cleaned


def _derive_known_and_linked_ids(
    workloads: list[Any] | None,
    linked_dependency_ids: set[str] | None,
) -> tuple[set[str], set[str]]:
    known: set[str] = set()
    linked: set[str] = {str(x).strip().lower() for x in (linked_dependency_ids or set()) if str(x).strip()}
    for w in workloads or []:
        rid = w.get("resource_id", "") if isinstance(w, dict) else getattr(w, "resource_id", "")
        if isinstance(rid, str) and rid.strip():
            known.add(rid.strip().lower())
        raw_ev = (w.get("raw_evidence") if isinstance(w, dict) else getattr(w, "raw_evidence", None)) or {}
        if isinstance(raw_ev, dict):
            for key in ("linked_dependency_ids", "storage_account_id", "key_vault_id"):
                val = raw_ev.get(key)
                if isinstance(val, str) and val.strip():
                    linked.add(val.strip().lower())
                elif isinstance(val, (list, tuple, set)):
                    for item in val:
                        if isinstance(item, str) and item.strip():
                            linked.add(item.strip().lower())
    return known, linked


def _normalize_incident_alert_ids(incident: dict[str, Any]) -> list[str]:
    raw_ids = _parse_json_container(incident.get("alert_ids") or incident.get("alertIds"))
    if not isinstance(raw_ids, (list, tuple, set)):
        return []
    out: list[str] = []
    seen: set[str] = set()
    for item in raw_ids:
        cid = normalize_external_alert_id(item)
        if cid and cid not in seen:
            seen.add(cid)
            out.append(cid)
    return out


def filter_ai_security_alerts(
    alerts: list[dict[str, Any]],
    incidents: list[dict[str, Any]] | None = None,
    workloads: list[Any] | None = None,
    *,
    linked_dependency_ids: set[str] | None = None,
    lookback_hours: int = 168,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Filter Defender/CNAPP alerts and Sentinel incidents to active AI-relevant signals with ingress redaction."""
    ref_now = now or datetime.now(timezone.utc)
    known_ids, linked_ids = _derive_known_and_linked_ids(workloads, linked_dependency_ids)

    kept_alerts: list[dict[str, Any]] = []
    kept_alert_ids: set[str] = set()
    drop_reasons: dict[str, int] = {}
    dropped_alerts = 0

    for raw in alerts or []:
        if not isinstance(raw, dict):
            continue
        keep, reason = is_ai_relevant_alert(
            raw,
            known_ids,
            linked_ids,
            lookback_hours=lookback_hours,
            now=ref_now,
        )
        if not keep:
            dropped_alerts += 1
            drop_reasons[reason] = drop_reasons.get(reason, 0) + 1
            continue
        cid = _canonical_id_from_alert(raw)
        clean = _sanitize_alert_record(
            raw,
            extra={
                "canonical_alert_id": cid,
                "ai_relevance_reason": reason,
            },
        )
        kept_alerts.append(clean)
        for key in (
            cid,
            normalize_external_alert_id(raw.get("system_alert_id")),
            normalize_external_alert_id(raw.get("vendor_original_id")),
            normalize_external_alert_id(raw.get("id")),
            normalize_external_alert_id(raw.get("name")),
        ):
            if key:
                kept_alert_ids.add(key)

    kept_incidents: list[dict[str, Any]] = []
    dropped_incidents = 0
    for inc in incidents or []:
        if not isinstance(inc, dict):
            continue
        status = str(inc.get("status") or "").strip().lower()
        classification = str(inc.get("classification") or "").strip().lower()
        if status in _DROPPED_INCIDENT_STATUSES or status in _DROPPED_ALERT_STATUSES:
            dropped_incidents += 1
            reason = f"dropped_incident_status:{status}"
            drop_reasons[reason] = drop_reasons.get(reason, 0) + 1
            continue
        if classification in _DROPPED_CLASSIFICATIONS:
            dropped_incidents += 1
            reason = f"dropped_incident_classification:{classification}"
            drop_reasons[reason] = drop_reasons.get(reason, 0) + 1
            continue
        if _is_echo_loop_record(inc):
            dropped_incidents += 1
            drop_reasons["dropped_echo_loop"] = drop_reasons.get("dropped_echo_loop", 0) + 1
            continue
        if lookback_hours > 0:
            ts = _parse_utc_timestamp(inc.get("time_generated_utc") or inc.get("timeGeneratedUtc"))
            if ts is not None and ts < ref_now - timedelta(hours=lookback_hours):
                dropped_incidents += 1
                drop_reasons["dropped_expired_lookback"] = drop_reasons.get("dropped_expired_lookback", 0) + 1
                continue

        norm_inc_alert_ids = _normalize_incident_alert_ids(inc)
        if set(norm_inc_alert_ids) & kept_alert_ids:
            inc_reason = "incident_linked_ai_alert"
        else:
            res_ok, inc_reason = _passes_ai_resource_gates(inc, known_ids, linked_ids)
            if not res_ok:
                dropped_incidents += 1
                drop_reasons["dropped_incident_non_ai"] = drop_reasons.get("dropped_incident_non_ai", 0) + 1
                continue

        kept_incidents.append(
            _sanitize_alert_record(
                inc,
                extra={
                    "normalized_alert_ids": norm_inc_alert_ids,
                    "ai_relevance_reason": inc_reason,
                },
            )
        )

    return {
        "alerts": kept_alerts,
        "incidents": kept_incidents,
        "filtered_out_alerts_count": dropped_alerts,
        "filtered_out_incidents_count": dropped_incidents,
        "filtered_out_count": dropped_alerts + dropped_incidents,
        "drop_reasons": drop_reasons,
    }
