"""
OCSF 1.3.0 SIEM Push Engine, SSRF-Hardened Sinks & Persistent Watermarks (`connector/integrations/siem_push.py`).

Pushes sanitized Truvan AI posture findings as OCSF 1.3.0 Security Findings
(`category_uid: 2`, `class_uid: 2001`) to external SIEM/SOAR targets:
- `WebhookSink`: HTTPS POST with HMAC-SHA256 (`X-TruvanAI-Timestamp`, `X-TruvanAI-Signature-256`)
- `SentinelDcrSink`: Azure Monitor Logs Ingestion API via DCR (isolated SP; refuses connector SP reuse)
- `SplunkHecSink`: Splunk HEC `/services/collector/event` with `Authorization: Splunk <token>`

All outbound URLs pass strict SSRF validation (HTTPS-only, no credentials/whitespace,
DNS/literal private/loopback/link-local/IMDS/CGNAT/ULA/multicast/reserved IP blocking,
no redirects), secrets/prompts are scrubbed, and `SiemPushWatermarkStore` persists
payload hashes in SQLite/PostgreSQL only after `2xx` acknowledgements.
"""

from __future__ import annotations

import base64
import copy
from datetime import datetime, timezone
import hashlib
import hmac
import inspect
import ipaddress
import json
import logging
import os
from pathlib import Path
import re
import socket
import time
from typing import Any, Callable, Sequence
from urllib.parse import quote, urlsplit, urlunsplit

import httpx

from config import DEFAULT_DATA_DIR
from db import StorageBackend, adapt_sql, open_db_connection, resolve_backend
from redactor import REDACTED_TOKEN, sanitize_evidence_payload

logger = logging.getLogger(__name__)

DEFAULT_SIEM_WATERMARK_DB_FILE = DEFAULT_DATA_DIR / "siem_watermarks.sqlite3"
DEFAULT_TIMEOUT_SECONDS = 10.0
DEFAULT_MAX_ATTEMPTS = 3
DEFAULT_BACKOFF_BASE_SECONDS = 0.5
DEFAULT_SENTINEL_STREAM_NAME = "Custom-TruvanAIFindings_CL"
DEFAULT_SPLUNK_SOURCE = "truvanai:aispm"
DEFAULT_SPLUNK_SOURCETYPE = "ocsf:security_finding"
SENTINEL_DCE_SUFFIXES: tuple[str, ...] = (".ingest.monitor.azure.com",)
ENTRA_TOKEN_SUFFIXES: tuple[str, ...] = (".login.microsoftonline.com", "login.microsoftonline.com")

ECHO_LOOP_EXCLUDED_RULES: frozenset[str] = frozenset(
    {
        "R17-ACTIVE-DEFENDER-ALERT",
        "R11-SCC-ACTIVE-FINDING",
        "A20-GUARDDUTY-AI-EGRESS-FINDING",
    }
)

_STRIPPED_PROMPT_AND_BLOB_KEYS: frozenset[str] = frozenset(
    {
        "prompt",
        "raw_prompt",
        "system_prompt",
        "user_prompt",
        "assistant_prompt",
        "prompt_ref",
        "raw_prompt_ref",
        "system_prompt_ref",
        "user_prompt_ref",
        "assistant_prompt_ref",
        "completion",
        "messages",
        "extendedproperties",
        "extended_properties",
    }
)

_EXPLICIT_SECRET_ENV_VARS: tuple[str, ...] = (
    "CONNECTOR_CLIENT_SECRET",
    "CONNECTOR_WEBHOOK_SECRET",
    "SENTINEL_PUSH_CLIENT_SECRET",
    "SPLUNK_HEC_TOKEN",
    "AISPM_INTEGRATION_TOKEN",
    "AISPM_CONTROL_TOKEN",
    "EVENTGRID_WEBHOOK_SECRET",
    "GITHUB_TOKEN",
    "GITLAB_TOKEN",
    "ADO_PAT",
    "ADO_BEARER_TOKEN",
    "BITBUCKET_APP_PASSWORD",
    "BITBUCKET_TOKEN",
)

_SECRET_ENV_NAME_RE = re.compile(
    r"(?:^|_)(?:SECRET|TOKEN|PASSWORD|PASSWD|API_KEY|PRIVATE_KEY|ACCESS_KEY|CREDENTIAL|SIGNING_KEY)(?:$|_)",
    re.IGNORECASE,
)

_SEVERITY_MAP: dict[str, tuple[int, str]] = {
    "CRITICAL": (5, "Critical"),
    "HIGH": (4, "High"),
    "MEDIUM": (3, "Medium"),
    "GUARDED": (3, "Medium"),
    "LOW": (2, "Low"),
    "SAFE": (1, "Informational"),
    "INFO": (1, "Informational"),
    "INFORMATIONAL": (1, "Informational"),
}

_SAFE_PATH_SEGMENT_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")
_ULA_NETWORK = ipaddress.ip_network("fc00::/7")
_LINK_LOCAL_V6_NETWORK = ipaddress.ip_network("fe80::/10")
_SUBSCRIPTION_ID_RE = re.compile(r"/subscriptions/([^/]+)", re.IGNORECASE)
_AWS_ARN_ACCOUNT_RE = re.compile(r"^arn:[^:]+:[^:]*:[^:]*:(\d{12}):")
_GCP_PROJECT_RE = re.compile(r"(?:^|/)projects/([^/]+)")


class SiemPushError(RuntimeError):
    """Raised when an outbound SIEM push fails."""


class SiemPushValidationError(SiemPushError, ValueError):
    """Raised when an outbound URL, identity constraint, or sink config is invalid."""


# --------------------------------------------------------------------------- #
# Sanitization & Secret Scrubbing
# --------------------------------------------------------------------------- #
def _as_dict(obj: Any) -> dict[str, Any]:
    if obj is None:
        return {}
    if isinstance(obj, dict):
        return dict(obj)
    if hasattr(obj, "model_dump"):
        return dict(obj.model_dump())
    return {}


def _collect_configured_secrets(extra_secrets: Sequence[str] = ()) -> tuple[str, ...]:
    values: list[str] = []
    for var in _EXPLICIT_SECRET_ENV_VARS:
        val = os.getenv(var, "").strip()
        if val:
            values.append(val)
    for key, raw_val in os.environ.items():
        if key.startswith(("AWS_", "GCP_")) and _SECRET_ENV_NAME_RE.search(key):
            val = raw_val.strip()
            if val:
                values.append(val)
    for secret in extra_secrets:
        s = str(secret or "").strip()
        if s:
            values.append(s)
    # Deduplicate longest-first; ignore 1-2 char placeholders so normal numbers/codes aren't mangled.
    unique = sorted({v for v in values if len(v) >= 3}, key=len, reverse=True)
    return tuple(unique)


def _scrub_secret_values_in_text(text: str, secrets: Sequence[str]) -> str:
    cleaned = str(text or "")
    if not cleaned or not secrets:
        return cleaned
    variants: list[str] = []
    for secret in secrets:
        if not secret:
            continue
        variants.append(secret)
        encoded = quote(secret, safe="")
        if encoded != secret:
            variants.append(encoded)
        if len(secret) >= 4:
            b64_raw = base64.b64encode(secret.encode("utf-8")).decode("ascii")
            b64_pat = base64.b64encode(f":{secret}".encode("utf-8")).decode("ascii")
            variants.extend((b64_pat, b64_raw))
    for candidate in sorted(set(variants), key=len, reverse=True):
        if candidate:
            cleaned = cleaned.replace(candidate, REDACTED_TOKEN)
    return cleaned


def _strip_prompt_keys(payload: Any) -> Any:
    if isinstance(payload, dict):
        cleaned: dict[str, Any] = {}
        for k, v in payload.items():
            key_str = str(k)
            if key_str.lower() in _STRIPPED_PROMPT_AND_BLOB_KEYS:
                continue
            cleaned[key_str] = _strip_prompt_keys(v)
        return cleaned
    if isinstance(payload, list):
        return [_strip_prompt_keys(item) for item in payload]
    if isinstance(payload, tuple):
        return [_strip_prompt_keys(item) for item in payload]
    return payload


def _scrub_secrets_recursive(payload: Any, secrets: Sequence[str]) -> Any:
    if isinstance(payload, str):
        return _scrub_secret_values_in_text(payload, secrets)
    if isinstance(payload, dict):
        return {str(k): _scrub_secrets_recursive(v, secrets) for k, v in payload.items()}
    if isinstance(payload, list):
        return [_scrub_secrets_recursive(item, secrets) for item in payload]
    return payload


def sanitize_ocsf_event(event: dict[str, Any], *, extra_secrets: Sequence[str] = ()) -> dict[str, Any]:
    """Strip prompt/message/extendedProperties keys, run redactor, and scrub configured env secrets."""
    stripped = _strip_prompt_keys(event)
    redacted, _ = sanitize_evidence_payload(stripped)
    stripped_again = _strip_prompt_keys(redacted)
    secrets = _collect_configured_secrets(extra_secrets)
    return _scrub_secrets_recursive(stripped_again, secrets)


# --------------------------------------------------------------------------- #
# OCSF 1.3.0 Security Finding Builder & Extractor
# --------------------------------------------------------------------------- #
def _parse_epoch_ms(raw_ts: Any, fallback_ms: int) -> int:
    if isinstance(raw_ts, (int, float)) and not isinstance(raw_ts, bool):
        val = int(raw_ts)
        return val * 1000 if val < 10_000_000_000 else val
    if isinstance(raw_ts, str) and raw_ts.strip():
        text = raw_ts.strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(text)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return int(dt.timestamp() * 1000)
        except ValueError:
            pass
    return fallback_ms


def _epoch_ms_to_iso_utc(epoch_ms: int) -> str:
    return (
        datetime.fromtimestamp(epoch_ms / 1000.0, tz=timezone.utc)
        .isoformat()
        .replace("+00:00", "Z")
    )


def _infer_account_or_sub(finding: dict[str, Any], workload: dict[str, Any], resource_id: str) -> str:
    raw_ev = workload.get("raw_evidence") if isinstance(workload.get("raw_evidence"), dict) else {}
    for candidate in (
        finding.get("account_id"),
        finding.get("subscription_id"),
        workload.get("account_id"),
        workload.get("subscription_id"),
        raw_ev.get("subscription_id"),
        raw_ev.get("account_id"),
        raw_ev.get("project_id"),
    ):
        val = str(candidate or "").strip()
        if val:
            return val
    if resource_id:
        m_sub = _SUBSCRIPTION_ID_RE.search(resource_id)
        if m_sub:
            return m_sub.group(1)
        m_aws = _AWS_ARN_ACCOUNT_RE.match(resource_id)
        if m_aws:
            return m_aws.group(1)
        m_gcp = _GCP_PROJECT_RE.search(resource_id)
        if m_gcp:
            return m_gcp.group(1)
    return ""


def _infer_owner(finding: dict[str, Any], workload: dict[str, Any]) -> str:
    tags = workload.get("tags") if isinstance(workload.get("tags"), dict) else {}
    raw_ev = workload.get("raw_evidence") if isinstance(workload.get("raw_evidence"), dict) else {}
    for candidate in (
        workload.get("owner"),
        tags.get("owner"),
        tags.get("Owner"),
        raw_ev.get("owner"),
        finding.get("owner"),
    ):
        val = str(candidate or "").strip()
        if val:
            return val
    return ""


def build_ocsf_finding(
    finding: dict[str, Any] | Any,
    workload: dict[str, Any] | Any | None = None,
    *,
    is_test: bool = False,
) -> dict[str, Any]:
    """Map a Truvan AI finding (+ optional workload) into an OCSF 1.3.0 Security Finding."""
    f = _strip_prompt_keys(_as_dict(finding))
    w = _strip_prompt_keys(_as_dict(workload))

    now_ms = int(time.time() * 1000)
    event_ms = _parse_epoch_ms(f.get("time") or f.get("timestamp") or f.get("observed_at"), now_ms)
    time_dt = _epoch_ms_to_iso_utc(event_ms)

    rule_id = str(f.get("rule_id") or f.get("rule") or "UNKNOWN-RULE").strip()
    title = str(f.get("title") or rule_id).strip()
    evidence = str(f.get("evidence") or f.get("desc") or "").strip()

    workload_id = str(w.get("id") or f.get("workload_id") or "").strip()
    resource_id = str(w.get("resource_id") or f.get("resource_id") or f.get("resource") or "").strip()
    workload_name = str(w.get("name") or f.get("workload_name") or workload_id or resource_id).strip()
    resource_type = str(w.get("resource_type") or f.get("resource_type") or "").strip()
    cloud = str(w.get("cloud") or f.get("cloud") or "azure").strip().lower()
    location = str(w.get("location") or f.get("location") or f.get("region") or "").strip()
    workload_kind = str(w.get("workload_kind") or f.get("workload_kind") or "").strip()
    is_agent = bool(w.get("is_agent") if "is_agent" in w else f.get("is_agent", False))
    models = list(w.get("models") or f.get("models") or [])
    tools_observed = list(w.get("tools_observed") or f.get("tools_observed") or [])

    account_or_sub = _infer_account_or_sub(f, w, resource_id)
    owner = _infer_owner(f, w)
    cloud_title = {"azure": "Azure", "aws": "AWS", "gcp": "GCP"}.get(
        cloud, cloud.upper() if cloud else "Unknown"
    )

    sev_raw = str(f.get("severity") or "INFO").strip().upper()
    severity_id, severity_label = _SEVERITY_MAP.get(sev_raw, (0, "Unknown"))

    raw_act = f.get("activity_id")
    activity_id = 2 if raw_act == 2 else 1
    activity_name = "Update" if activity_id == 2 else "Create"
    type_uid = 200100 + activity_id

    target_uid = workload_id or resource_id or title or "global"
    explicit_dedup = str(f.get("dedup_key") or "").strip()
    if explicit_dedup:
        dedup_key = explicit_dedup
    else:
        acct_part = account_or_sub or "default"
        prefix = "test:" if is_test else ""
        dedup_key = f"{prefix}{cloud}:{acct_part}:{rule_id}:{target_uid}"

    finding_uid = f"{rule_id}:{workload_id or resource_id or 'global'}"

    event: dict[str, Any] = {
        "metadata": {
            "version": "1.3.0",
            "product": {
                "name": "Truvan AI",
                "vendor_name": "Truvan AI",
                "feature": {"name": "AI-SPM Connector"},
            },
            "uid": dedup_key,
            "logged_time": now_ms,
            "is_test": bool(is_test),
        },
        "category_uid": 2,
        "category_name": "Findings",
        "class_uid": 2001,
        "class_name": "Security Finding",
        "activity_id": activity_id,
        "activity_name": activity_name,
        "type_uid": type_uid,
        "severity_id": severity_id,
        "severity": severity_label,
        "status_id": 1,
        "status": "New",
        "time": event_ms,
        "time_dt": time_dt,
        "finding_info": {
            "uid": finding_uid,
            "title": title,
            "desc": evidence,
            "types": [rule_id] if rule_id else [],
            "analytic": {
                "uid": rule_id,
                "name": rule_id,
                "type": "Rule",
                "type_id": 1,
            },
        },
        "resources": [
            {
                "uid": resource_id or workload_id,
                "name": workload_name,
                "type": resource_type,
                "cloud_partition": cloud,
                "region": location,
                "owner": {"name": owner},
                "data": {
                    "workload_kind": workload_kind,
                    "is_agent": is_agent,
                    "models": models,
                    "tools_observed": tools_observed,
                },
            }
        ],
        "cloud": {
            "provider": cloud_title,
            "account": {"uid": account_or_sub},
            "region": location,
        },
        "unmapped": {
            "owasp_llm": list(f.get("owasp_llm") or []),
            "owasp_agentic": list(f.get("owasp_agentic") or []),
            "mitre_atlas": list(f.get("mitre_atlas") or []),
            "finding_type": str(f.get("finding_type") or "RISK_INDICATOR"),
            "suppression_key": str(f.get("suppression_key") or ""),
        },
    }
    return sanitize_ocsf_event(event)


def _is_pushable_finding(finding: dict[str, Any]) -> bool:
    if finding.get("passed") is True:
        return False
    if finding.get("suppressed") is True or str(finding.get("suppressed_reason") or "").strip():
        return False
    rule_id = str(finding.get("rule_id") or finding.get("rule") or "").strip()
    if not rule_id or rule_id in ECHO_LOOP_EXCLUDED_RULES:
        return False
    return True


def extract_pushable_findings(summary: Any) -> list[dict[str, Any]]:
    """Extract failing non-echo-loop findings from a `PostureSummary` (or dict) as OCSF 1.3.0 events."""
    s = _as_dict(summary)
    if not s:
        return []

    events: list[dict[str, Any]] = []
    default_sub = str(s.get("subscription_id") or "").strip()
    aws_posture = _as_dict(s.get("aws_posture"))
    aws_acct = str(aws_posture.get("account_id") or "").strip()
    gcp_posture = _as_dict(s.get("gcp_posture"))
    gcp_projects = [str(p) for p in (gcp_posture.get("project_ids") or []) if str(p).strip()]
    default_gcp_project = gcp_projects[0] if gcp_projects else ""

    for raw_wl in s.get("workloads") or []:
        wl = _as_dict(raw_wl)
        if not wl:
            continue
        cloud = str(wl.get("cloud") or "azure").strip().lower()
        if cloud == "azure" and default_sub and not wl.get("subscription_id"):
            wl["subscription_id"] = default_sub
        elif cloud == "aws" and aws_acct and not wl.get("account_id"):
            wl["account_id"] = aws_acct
        elif cloud == "gcp" and default_gcp_project and not wl.get("account_id"):
            wl["account_id"] = default_gcp_project

        for raw_f in wl.get("findings") or []:
            f = _as_dict(raw_f)
            if not _is_pushable_finding(f):
                continue
            events.append(build_ocsf_finding(f, wl))

    for raw_f in aws_posture.get("enforcement_findings") or []:
        f = _as_dict(raw_f)
        if not _is_pushable_finding(f):
            continue
        res = str(f.get("resource") or "").strip()
        ctx = {
            "id": res or (f"aws:{aws_acct}" if aws_acct else "aws:account"),
            "name": res or (f"aws:{aws_acct}" if aws_acct else "aws:account"),
            "resource_id": res,
            "resource_type": "AWS::Account",
            "cloud": "aws",
            "account_id": aws_acct,
            "location": res if re.fullmatch(r"[a-z]{2}-[a-z]+-\d", res) else "",
        }
        events.append(build_ocsf_finding(f, ctx))

    for raw_f in gcp_posture.get("enforcement_findings") or []:
        f = _as_dict(raw_f)
        if not _is_pushable_finding(f):
            continue
        res = str(f.get("resource") or "").strip()
        ctx = {
            "id": res or (f"gcp:{default_gcp_project}" if default_gcp_project else "gcp:project"),
            "name": res or (f"gcp:{default_gcp_project}" if default_gcp_project else "gcp:project"),
            "resource_id": res,
            "resource_type": "gcp.project",
            "cloud": "gcp",
            "account_id": default_gcp_project,
            "location": "",
        }
        events.append(build_ocsf_finding(f, ctx))

    for raw_f in s.get("findings") or []:
        f = _as_dict(raw_f)
        if not _is_pushable_finding(f):
            continue
        events.append(build_ocsf_finding(f))

    return events


def compute_payload_hash(ocsf_event: dict[str, Any]) -> str:
    """Compute a deterministic SHA-256 hash of an OCSF finding excluding volatile timestamps."""
    normalized = copy.deepcopy(ocsf_event)
    meta = normalized.get("metadata")
    if isinstance(meta, dict):
        meta.pop("logged_time", None)
    normalized.pop("time", None)
    normalized.pop("time_dt", None)
    canonical = json.dumps(normalized, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


# --------------------------------------------------------------------------- #
# SSRF Validation & Hardened HTTP Transport
# --------------------------------------------------------------------------- #
def _is_blocked_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped
    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_unspecified
        or ip_obj.is_reserved
        or not ip_obj.is_global
    ):
        return True
    if isinstance(ip_obj, ipaddress.IPv4Address):
        return ip_obj in _CGNAT_NETWORK
    return ip_obj in _ULA_NETWORK or ip_obj in _LINK_LOCAL_V6_NETWORK


def _extract_resolved_ips(raw_records: Any) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    if not raw_records:
        return []
    ips: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    for item in raw_records:
        ip_str: str | None = None
        if isinstance(item, str):
            ip_str = item
        elif isinstance(item, (tuple, list)) and len(item) >= 5:
            sockaddr = item[4]
            if isinstance(sockaddr, (tuple, list)) and sockaddr:
                ip_str = str(sockaddr[0])
        elif isinstance(item, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
            ips.append(item)
            continue
        if not ip_str:
            continue
        clean = ip_str.strip().split("%", 1)[0]
        try:
            ips.append(ipaddress.ip_address(clean))
        except ValueError as exc:
            raise SiemPushValidationError("DNS resolver returned invalid IP address") from exc
    return ips


def _invoke_dns_resolver(
    dns_resolver: Callable[..., Any] | None,
    host: str,
    port: int,
) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    if dns_resolver is None:
        try:
            records = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise SiemPushValidationError("Failed to resolve outbound host") from exc
        ips = _extract_resolved_ips(records)
    else:
        try:
            sig = inspect.signature(dns_resolver)
            positional = [
                p
                for p in sig.parameters.values()
                if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
            ]
            if len(positional) == 1:
                records = dns_resolver(host)
            else:
                records = dns_resolver(host, port)
        except TypeError:
            records = dns_resolver(host)
        except OSError as exc:
            raise SiemPushValidationError("Failed to resolve outbound host") from exc
        ips = _extract_resolved_ips(records)
    if not ips:
        raise SiemPushValidationError("Outbound host resolved to zero IP addresses")
    return ips


def _matches_host_suffix(host: str, allowed_host_suffixes: Sequence[str]) -> bool:
    for suffix in allowed_host_suffixes:
        clean = suffix.strip().lower().lstrip(".")
        if not clean:
            continue
        if host == clean or host.endswith(f".{clean}"):
            return True
    return False


def validate_outbound_url(
    url: str,
    allowed_host_suffixes: Sequence[str] | None = None,
    dns_resolver: Callable[..., Any] | None = None,
    *,
    allow_insecure_local_for_tests: bool = False,
) -> str:
    """Validate an outbound SIEM target URL against SSRF, credential smuggling, and plaintext HTTP."""
    if not isinstance(url, str) or not url or any(ch.isspace() for ch in url):
        raise SiemPushValidationError("Outbound URL must be a non-empty string without whitespace")

    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError as exc:
        raise SiemPushValidationError("Malformed outbound URL") from exc

    if parts.username is not None or parts.password is not None:
        raise SiemPushValidationError("Outbound URL must not contain embedded credentials")

    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    if not host:
        raise SiemPushValidationError("Outbound URL must include a hostname")

    is_local_test_host = allow_insecure_local_for_tests and host in ("127.0.0.1", "localhost")
    if is_local_test_host:
        if scheme not in ("http", "https"):
            raise SiemPushValidationError("Local test URL must use http or https")
    elif scheme != "https":
        raise SiemPushValidationError("Outbound URL must use https")

    if allowed_host_suffixes and not is_local_test_host:
        if not _matches_host_suffix(host, allowed_host_suffixes):
            raise SiemPushValidationError("Outbound URL host is not in allowed suffixes")

    effective_port = port or (80 if scheme == "http" else 443)

    if is_local_test_host:
        if dns_resolver is not None:
            for ip_obj in _invoke_dns_resolver(dns_resolver, host, effective_port):
                if not ip_obj.is_loopback and _is_blocked_ip(ip_obj):
                    raise SiemPushValidationError("Local test host resolved to disallowed non-loopback IP")
        return url

    try:
        literal_ip = ipaddress.ip_address(host.split("%", 1)[0])
    except ValueError:
        literal_ip = None

    if literal_ip is not None:
        if _is_blocked_ip(literal_ip):
            raise SiemPushValidationError("Outbound IP address is blocked by SSRF policy")
        return url

    for ip_obj in _invoke_dns_resolver(dns_resolver, host, effective_port):
        if _is_blocked_ip(ip_obj):
            raise SiemPushValidationError("Outbound hostname resolved to a blocked IP address")

    return url


def _safe_retry_delay(resp: httpx.Response | None, attempt: int, backoff_base: float) -> float:
    base_delay = max(0.0, backoff_base) * (2**attempt)
    if resp is not None:
        ra = resp.headers.get("Retry-After", "").strip()
        if ra:
            try:
                return min(max(0.0, float(ra)), max(base_delay, 2.0))
            except ValueError:
                pass
    return base_delay


def _post_with_retry(
    url: str,
    *,
    headers: dict[str, str],
    content: bytes | None = None,
    data: dict[str, str] | None = None,
    secrets: Sequence[str] = (),
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    max_attempts: int = DEFAULT_MAX_ATTEMPTS,
    backoff_base: float = DEFAULT_BACKOFF_BASE_SECONDS,
    sleep_fn: Callable[[float], None] = time.sleep,
    transport: httpx.BaseTransport | None = None,
) -> int:
    """Execute an outbound POST with redirects disabled and bounded retry on 429/5xx.

    Never echoes response bodies, URL query parameters, or secrets in raised errors.
    """
    client_kwargs: dict[str, Any] = {
        "timeout": timeout,
        "follow_redirects": False,
    }
    if transport is not None:
        client_kwargs["transport"] = transport

    last_status: int | None = None
    last_exc_name: str = ""
    with httpx.Client(**client_kwargs) as client:
        for attempt in range(max(1, int(max_attempts))):
            resp: httpx.Response | None = None
            try:
                resp = client.post(url, headers=headers, content=content, data=data)
            except httpx.HTTPError as exc:
                last_exc_name = type(exc).__name__
                if attempt < max_attempts - 1:
                    sleep_fn(_safe_retry_delay(None, attempt, backoff_base))
                    continue
                raise SiemPushError(_scrub_secret_values_in_text(f"Outbound HTTP transport error: {last_exc_name}", secrets)) from exc

            last_status = resp.status_code
            if 200 <= resp.status_code < 300:
                return resp.status_code
            if 300 <= resp.status_code < 400:
                raise SiemPushValidationError(f"Outbound redirect blocked (HTTP {resp.status_code})")
            if resp.status_code == 429 or 500 <= resp.status_code < 600:
                if attempt < max_attempts - 1:
                    sleep_fn(_safe_retry_delay(resp, attempt, backoff_base))
                    continue
                raise SiemPushError(f"Outbound HTTP {resp.status_code} after {max_attempts} attempts")
            raise SiemPushError(f"Outbound HTTP {resp.status_code}")

    raise SiemPushError(f"Outbound request failed ({last_status or last_exc_name or 'unknown'})")


# --------------------------------------------------------------------------- #
# Persistent Watermark Store (SQLite / PostgreSQL)
# --------------------------------------------------------------------------- #
class SiemPushWatermarkStore:
    """Dual-backend store tracking last pushed `payload_hash` per `(sink_name, dedup_key)`."""

    def __init__(
        self,
        db_path: Path | None = None,
        *,
        database_url: str | None = None,
    ) -> None:
        self.backend: StorageBackend
        self.backend, self.database_url = resolve_backend(db_path, database_url)
        self.db_path = Path(db_path) if db_path is not None else DEFAULT_SIEM_WATERMARK_DB_FILE
        if self.backend == "sqlite":
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> Any:
        return open_db_connection(self.backend, database_url=self.database_url, db_path=self.db_path)

    def _sql(self, sql: str) -> str:
        return adapt_sql(sql, self.backend)

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS siem_push_watermarks (
                    sink_name TEXT NOT NULL,
                    dedup_key TEXT NOT NULL,
                    payload_hash TEXT NOT NULL,
                    pushed_at TEXT NOT NULL,
                    PRIMARY KEY (sink_name, dedup_key)
                )
                """
            )
            conn.commit()

    def get_watermark(self, sink_name: str, dedup_key: str) -> dict[str, str] | None:
        with self._connect() as conn:
            row = conn.execute(
                self._sql(
                    "SELECT sink_name, dedup_key, payload_hash, pushed_at "
                    "FROM siem_push_watermarks WHERE sink_name = ? AND dedup_key = ?"
                ),
                (sink_name, dedup_key),
            ).fetchone()
        if not row:
            return None
        return {
            "sink_name": str(row["sink_name"]),
            "dedup_key": str(row["dedup_key"]),
            "payload_hash": str(row["payload_hash"]),
            "pushed_at": str(row["pushed_at"]),
        }

    def should_push(self, sink_name: str, dedup_key: str, payload_hash: str) -> bool:
        with self._connect() as conn:
            row = conn.execute(
                self._sql(
                    "SELECT payload_hash FROM siem_push_watermarks "
                    "WHERE sink_name = ? AND dedup_key = ?"
                ),
                (sink_name, dedup_key),
            ).fetchone()
        if not row:
            return True
        return str(row["payload_hash"]) != str(payload_hash)

    def record_push(
        self,
        sink_name: str,
        dedup_key: str,
        payload_hash: str,
        pushed_at: str | None = None,
    ) -> None:
        ts = pushed_at or datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        with self._connect() as conn:
            conn.execute(
                self._sql(
                    """
                    INSERT INTO siem_push_watermarks (sink_name, dedup_key, payload_hash, pushed_at)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT (sink_name, dedup_key) DO UPDATE SET
                        payload_hash = excluded.payload_hash,
                        pushed_at = excluded.pushed_at
                    """
                ),
                (sink_name, dedup_key, payload_hash, ts),
            )
            conn.commit()

    def summary(self) -> dict[str, Any]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT sink_name, COUNT(*) AS cnt, MAX(pushed_at) AS last_pushed_at "
                "FROM siem_push_watermarks GROUP BY sink_name"
            ).fetchall()
        by_sink: dict[str, dict[str, Any]] = {}
        total = 0
        latest = ""
        for row in rows:
            cnt = int(row["cnt"] or 0)
            last_ts = str(row["last_pushed_at"] or "")
            by_sink[str(row["sink_name"])] = {"count": cnt, "last_pushed_at": last_ts}
            total += cnt
            if last_ts > latest:
                latest = last_ts
        return {
            "backend": self.backend,
            "total_watermarks": total,
            "last_pushed_at": latest or None,
            "by_sink": by_sink,
        }


# --------------------------------------------------------------------------- #
# Sink Implementations
# --------------------------------------------------------------------------- #
def _watermark_partition(
    sink_name: str,
    events: Sequence[dict[str, Any]],
    watermark_store: SiemPushWatermarkStore | None,
) -> tuple[list[tuple[dict[str, Any], str, str]], int]:
    """Filter events via watermark store; return `(pending[(event, dedup_key, payload_hash)], skipped)`."""
    pending: list[tuple[dict[str, Any], str, str]] = []
    skipped = 0
    for raw_ev in events:
        ev = sanitize_ocsf_event(raw_ev)
        meta = ev.get("metadata") if isinstance(ev.get("metadata"), dict) else {}
        is_test = bool(meta.get("is_test", False))
        dedup_key = str(meta.get("uid") or "").strip()
        p_hash = compute_payload_hash(ev)
        if not is_test and watermark_store is not None and dedup_key:
            if not watermark_store.should_push(sink_name, dedup_key, p_hash):
                skipped += 1
                continue
        pending.append((ev, dedup_key, p_hash))
    return pending, skipped


class WebhookSink:
    """Signed HTTPS webhook sink emitting OCSF 1.3.0 JSON payloads."""

    sink_name = "webhook"

    def __init__(
        self,
        *,
        url: str,
        secret: str,
        allow_insecure_local_for_tests: bool = False,
        dns_resolver: Callable[..., Any] | None = None,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        backoff_base: float = DEFAULT_BACKOFF_BASE_SECONDS,
        sleep_fn: Callable[[float], None] = time.sleep,
        time_fn: Callable[[], float] = time.time,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.url = validate_outbound_url(
            url,
            dns_resolver=dns_resolver,
            allow_insecure_local_for_tests=allow_insecure_local_for_tests,
        )
        self.secret = str(secret or "")
        if not self.secret:
            raise SiemPushValidationError("CONNECTOR_WEBHOOK_SECRET must be non-empty")
        self.allow_insecure_local_for_tests = allow_insecure_local_for_tests
        self.dns_resolver = dns_resolver
        self.timeout = timeout
        self.backoff_base = backoff_base
        self.sleep_fn = sleep_fn
        self.time_fn = time_fn
        self.transport = transport

    @classmethod
    def from_env(cls, *, allow_insecure_local_for_tests: bool = False) -> "WebhookSink | None":
        url = os.getenv("CONNECTOR_WEBHOOK_URL", "").strip()
        secret = os.getenv("CONNECTOR_WEBHOOK_SECRET", "").strip()
        if not url or not secret:
            return None
        return cls(url=url, secret=secret, allow_insecure_local_for_tests=allow_insecure_local_for_tests)

    def push(
        self,
        events: Sequence[dict[str, Any]],
        *,
        watermark_store: SiemPushWatermarkStore | None = None,
    ) -> dict[str, Any]:
        pending, skipped = _watermark_partition(self.sink_name, events, watermark_store)
        pushed = 0
        failed = 0
        status_codes: list[int] = []
        errors: list[str] = []

        for ev, dedup_key, p_hash in pending:
            try:
                validate_outbound_url(
                    self.url,
                    dns_resolver=self.dns_resolver,
                    allow_insecure_local_for_tests=self.allow_insecure_local_for_tests,
                )
                ts = str(int(self.time_fn()))
                raw_body = json.dumps(ev, separators=(",", ":"), ensure_ascii=False)
                sig = hmac.new(
                    self.secret.encode("utf-8"),
                    f"{ts}.{raw_body}".encode("utf-8"),
                    hashlib.sha256,
                ).hexdigest()
                headers = {
                    "Content-Type": "application/json",
                    "X-TruvanAI-Timestamp": ts,
                    "X-TruvanAI-Signature-256": f"sha256={sig}",
                }
                code = _post_with_retry(
                    self.url,
                    headers=headers,
                    content=raw_body.encode("utf-8"),
                    secrets=(self.secret,),
                    timeout=self.timeout,
                    backoff_base=self.backoff_base,
                    sleep_fn=self.sleep_fn,
                    transport=self.transport,
                )
                status_codes.append(code)
                pushed += 1
                is_test = bool((ev.get("metadata") or {}).get("is_test", False))
                if not is_test and watermark_store is not None and dedup_key:
                    watermark_store.record_push(self.sink_name, dedup_key, p_hash)
            except SiemPushError as exc:
                failed += 1
                errors.append(_scrub_secret_values_in_text(str(exc), (self.secret,)))

        return {
            "sink": self.sink_name,
            "pushed": pushed,
            "skipped": skipped,
            "failed": failed,
            "status_codes": status_codes,
            "errors": errors,
        }


class SentinelDcrSink:
    """Azure Monitor Logs Ingestion API (DCR) sink with strict SP identity isolation."""

    sink_name = "sentinel_dcr"

    def __init__(
        self,
        *,
        dce_url: str,
        dcr_immutable_id: str,
        stream_name: str = DEFAULT_SENTINEL_STREAM_NAME,
        tenant_id: str,
        client_id: str,
        client_secret: str,
        connector_client_id: str | None = None,
        token_url: str | None = None,
        allow_insecure_local_for_tests: bool = False,
        dns_resolver: Callable[..., Any] | None = None,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        backoff_base: float = DEFAULT_BACKOFF_BASE_SECONDS,
        sleep_fn: Callable[[float], None] = time.sleep,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.dce_url = validate_outbound_url(
            dce_url.rstrip("/"),
            allowed_host_suffixes=SENTINEL_DCE_SUFFIXES,
            dns_resolver=dns_resolver,
            allow_insecure_local_for_tests=allow_insecure_local_for_tests,
        ).rstrip("/")

        clean_dcr = str(dcr_immutable_id or "").strip()
        clean_stream = str(stream_name or DEFAULT_SENTINEL_STREAM_NAME).strip()
        clean_tenant = str(tenant_id or "").strip()
        clean_client_id = str(client_id or "").strip()
        clean_secret = str(client_secret or "")

        if not _SAFE_PATH_SEGMENT_RE.fullmatch(clean_dcr):
            raise SiemPushValidationError("Invalid SENTINEL_DCR_IMMUTABLE_ID")
        if not _SAFE_PATH_SEGMENT_RE.fullmatch(clean_stream):
            raise SiemPushValidationError("Invalid SENTINEL_STREAM_NAME")
        if not _SAFE_PATH_SEGMENT_RE.fullmatch(clean_tenant):
            raise SiemPushValidationError("Invalid SENTINEL_PUSH_TENANT_ID")
        if not clean_client_id or not clean_secret:
            raise SiemPushValidationError("SENTINEL_PUSH_CLIENT_ID and SENTINEL_PUSH_CLIENT_SECRET are required")

        ro_id = (
            os.getenv("CONNECTOR_CLIENT_ID", "").strip()
            if connector_client_id is None
            else str(connector_client_id).strip()
        )
        if ro_id and clean_client_id.lower() == ro_id.lower():
            raise SiemPushValidationError(
                "SENTINEL_PUSH_CLIENT_ID must not reuse read-only CONNECTOR_CLIENT_ID"
            )

        resolved_token_url = token_url or f"https://login.microsoftonline.com/{clean_tenant}/oauth2/v2.0/token"
        self.token_url = validate_outbound_url(
            resolved_token_url,
            allowed_host_suffixes=ENTRA_TOKEN_SUFFIXES,
            dns_resolver=dns_resolver,
            allow_insecure_local_for_tests=allow_insecure_local_for_tests,
        )

        self.dcr_immutable_id = clean_dcr
        self.stream_name = clean_stream
        self.tenant_id = clean_tenant
        self.client_id = clean_client_id
        self.client_secret = clean_secret
        self.connector_client_id = ro_id
        self.allow_insecure_local_for_tests = allow_insecure_local_for_tests
        self.dns_resolver = dns_resolver
        self.timeout = timeout
        self.backoff_base = backoff_base
        self.sleep_fn = sleep_fn
        self.transport = transport

    @classmethod
    def from_env(cls, *, allow_insecure_local_for_tests: bool = False) -> "SentinelDcrSink | None":
        dce_url = os.getenv("SENTINEL_DCE_URL", "").strip()
        dcr_id = os.getenv("SENTINEL_DCR_IMMUTABLE_ID", "").strip()
        stream = os.getenv("SENTINEL_STREAM_NAME", DEFAULT_SENTINEL_STREAM_NAME).strip() or DEFAULT_SENTINEL_STREAM_NAME
        tenant_id = (os.getenv("SENTINEL_PUSH_TENANT_ID", "") or os.getenv("CONNECTOR_TENANT_ID", "")).strip()
        client_id = os.getenv("SENTINEL_PUSH_CLIENT_ID", "").strip()
        client_secret = os.getenv("SENTINEL_PUSH_CLIENT_SECRET", "").strip()
        if not (dce_url and dcr_id and tenant_id and client_id and client_secret):
            return None
        return cls(
            dce_url=dce_url,
            dcr_immutable_id=dcr_id,
            stream_name=stream,
            tenant_id=tenant_id,
            client_id=client_id,
            client_secret=client_secret,
            allow_insecure_local_for_tests=allow_insecure_local_for_tests,
        )

    def _acquire_access_token(self) -> str:
        validate_outbound_url(
            self.token_url,
            allowed_host_suffixes=ENTRA_TOKEN_SUFFIXES,
            dns_resolver=self.dns_resolver,
            allow_insecure_local_for_tests=self.allow_insecure_local_for_tests,
        )
        client_kwargs: dict[str, Any] = {"timeout": self.timeout, "follow_redirects": False}
        if self.transport is not None:
            client_kwargs["transport"] = self.transport

        form = {
            "grant_type": "client_credentials",
            "client_id": self.client_id,
            "client_secret": self.client_secret,
            "scope": "https://monitor.azure.com/.default",
        }
        with httpx.Client(**client_kwargs) as client:
            for attempt in range(DEFAULT_MAX_ATTEMPTS):
                try:
                    resp = client.post(
                        self.token_url,
                        headers={"Content-Type": "application/x-www-form-urlencoded"},
                        data=form,
                    )
                except httpx.HTTPError as exc:
                    if attempt < DEFAULT_MAX_ATTEMPTS - 1:
                        self.sleep_fn(_safe_retry_delay(None, attempt, self.backoff_base))
                        continue
                    raise SiemPushError(f"Token request failed: {type(exc).__name__}") from exc

                if 200 <= resp.status_code < 300:
                    try:
                        payload = resp.json()
                    except ValueError as exc:
                        raise SiemPushError("Token endpoint returned invalid JSON") from exc
                    token = str(payload.get("access_token") or "") if isinstance(payload, dict) else ""
                    if not token:
                        raise SiemPushError("Token endpoint response missing access_token")
                    return token
                if 300 <= resp.status_code < 400:
                    raise SiemPushValidationError(f"Token endpoint redirect blocked (HTTP {resp.status_code})")
                if resp.status_code == 429 or 500 <= resp.status_code < 600:
                    if attempt < DEFAULT_MAX_ATTEMPTS - 1:
                        self.sleep_fn(_safe_retry_delay(resp, attempt, self.backoff_base))
                        continue
                raise SiemPushError(f"Token endpoint HTTP {resp.status_code}")

        raise SiemPushError("Token acquisition failed")

    def push(
        self,
        events: Sequence[dict[str, Any]],
        *,
        watermark_store: SiemPushWatermarkStore | None = None,
    ) -> dict[str, Any]:
        pending, skipped = _watermark_partition(self.sink_name, events, watermark_store)
        if not pending:
            return {
                "sink": self.sink_name,
                "pushed": 0,
                "skipped": skipped,
                "failed": 0,
                "status_codes": [],
                "errors": [],
            }

        ingest_url = (
            f"{self.dce_url}/dataCollectionRules/{self.dcr_immutable_id}"
            f"/streams/{self.stream_name}?api-version=2023-01-01"
        )
        token = ""
        try:
            validate_outbound_url(
                ingest_url,
                allowed_host_suffixes=SENTINEL_DCE_SUFFIXES,
                dns_resolver=self.dns_resolver,
                allow_insecure_local_for_tests=self.allow_insecure_local_for_tests,
            )
            token = self._acquire_access_token()
            body_bytes = json.dumps([item[0] for item in pending], ensure_ascii=False).encode("utf-8")
            code = _post_with_retry(
                ingest_url,
                headers={
                    "Authorization": f"Bearer {token}",
                    "Content-Type": "application/json",
                },
                content=body_bytes,
                secrets=(self.client_secret, token),
                timeout=self.timeout,
                backoff_base=self.backoff_base,
                sleep_fn=self.sleep_fn,
                transport=self.transport,
            )
        except SiemPushError as exc:
            msg = _scrub_secret_values_in_text(str(exc), (self.client_secret, token))
            return {
                "sink": self.sink_name,
                "pushed": 0,
                "skipped": skipped,
                "failed": len(pending),
                "status_codes": [],
                "errors": [msg],
            }

        for ev, dedup_key, p_hash in pending:
            is_test = bool((ev.get("metadata") or {}).get("is_test", False))
            if not is_test and watermark_store is not None and dedup_key:
                watermark_store.record_push(self.sink_name, dedup_key, p_hash)

        return {
            "sink": self.sink_name,
            "pushed": len(pending),
            "skipped": skipped,
            "failed": 0,
            "status_codes": [code],
            "errors": [],
        }


def _normalize_splunk_hec_url(raw_url: str) -> str:
    cleaned = str(raw_url or "").strip()
    if not cleaned or any(ch.isspace() for ch in cleaned):
        return cleaned
    try:
        parts = urlsplit(cleaned)
    except ValueError:
        return cleaned
    path = (parts.path or "").rstrip("/")
    if path.endswith("/services/collector/event"):
        norm_path = path
    elif path.endswith("/services/collector"):
        norm_path = f"{path}/event"
    else:
        norm_path = f"{path}/services/collector/event"
    return urlunsplit((parts.scheme, parts.netloc, norm_path, parts.query, parts.fragment))


class SplunkHecSink:
    """Splunk HTTP Event Collector (`/services/collector/event`) sink."""

    sink_name = "splunk_hec"

    def __init__(
        self,
        *,
        url: str,
        token: str,
        index: str = "",
        source: str = DEFAULT_SPLUNK_SOURCE,
        sourcetype: str = DEFAULT_SPLUNK_SOURCETYPE,
        allow_insecure_local_for_tests: bool = False,
        dns_resolver: Callable[..., Any] | None = None,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        backoff_base: float = DEFAULT_BACKOFF_BASE_SECONDS,
        sleep_fn: Callable[[float], None] = time.sleep,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        normalized = _normalize_splunk_hec_url(url)
        self.url = validate_outbound_url(
            normalized,
            dns_resolver=dns_resolver,
            allow_insecure_local_for_tests=allow_insecure_local_for_tests,
        )
        self.token = str(token or "")
        if not self.token:
            raise SiemPushValidationError("SPLUNK_HEC_TOKEN must be non-empty")
        self.index = str(index or "").strip()
        self.source = str(source or DEFAULT_SPLUNK_SOURCE).strip() or DEFAULT_SPLUNK_SOURCE
        self.sourcetype = str(sourcetype or DEFAULT_SPLUNK_SOURCETYPE).strip() or DEFAULT_SPLUNK_SOURCETYPE
        self.allow_insecure_local_for_tests = allow_insecure_local_for_tests
        self.dns_resolver = dns_resolver
        self.timeout = timeout
        self.backoff_base = backoff_base
        self.sleep_fn = sleep_fn
        self.transport = transport

    @classmethod
    def from_env(cls, *, allow_insecure_local_for_tests: bool = False) -> "SplunkHecSink | None":
        url = os.getenv("SPLUNK_HEC_URL", "").strip()
        token = os.getenv("SPLUNK_HEC_TOKEN", "").strip()
        if not url or not token:
            return None
        return cls(
            url=url,
            token=token,
            index=os.getenv("SPLUNK_HEC_INDEX", "").strip(),
            source=os.getenv("SPLUNK_HEC_SOURCE", DEFAULT_SPLUNK_SOURCE).strip() or DEFAULT_SPLUNK_SOURCE,
            sourcetype=os.getenv("SPLUNK_HEC_SOURCETYPE", DEFAULT_SPLUNK_SOURCETYPE).strip()
            or DEFAULT_SPLUNK_SOURCETYPE,
            allow_insecure_local_for_tests=allow_insecure_local_for_tests,
        )

    def push(
        self,
        events: Sequence[dict[str, Any]],
        *,
        watermark_store: SiemPushWatermarkStore | None = None,
    ) -> dict[str, Any]:
        pending, skipped = _watermark_partition(self.sink_name, events, watermark_store)
        pushed = 0
        failed = 0
        status_codes: list[int] = []
        errors: list[str] = []

        for ev, dedup_key, p_hash in pending:
            try:
                validate_outbound_url(
                    self.url,
                    dns_resolver=self.dns_resolver,
                    allow_insecure_local_for_tests=self.allow_insecure_local_for_tests,
                )
                epoch_s = round(float(ev.get("time") or (time.time() * 1000)) / 1000.0, 3)
                envelope: dict[str, Any] = {
                    "time": epoch_s,
                    "host": "truvanai-connector",
                    "source": self.source,
                    "sourcetype": self.sourcetype,
                    "event": ev,
                }
                if self.index:
                    envelope["index"] = self.index
                body_bytes = json.dumps(envelope, ensure_ascii=False).encode("utf-8")
                code = _post_with_retry(
                    self.url,
                    headers={
                        "Authorization": f"Splunk {self.token}",
                        "Content-Type": "application/json",
                    },
                    content=body_bytes,
                    secrets=(self.token,),
                    timeout=self.timeout,
                    backoff_base=self.backoff_base,
                    sleep_fn=self.sleep_fn,
                    transport=self.transport,
                )
                status_codes.append(code)
                pushed += 1
                is_test = bool((ev.get("metadata") or {}).get("is_test", False))
                if not is_test and watermark_store is not None and dedup_key:
                    watermark_store.record_push(self.sink_name, dedup_key, p_hash)
            except SiemPushError as exc:
                failed += 1
                errors.append(_scrub_secret_values_in_text(str(exc), (self.token,)))

        return {
            "sink": self.sink_name,
            "pushed": pushed,
            "skipped": skipped,
            "failed": failed,
            "status_codes": status_codes,
            "errors": errors,
        }


# --------------------------------------------------------------------------- #
# Orchestration Helpers for API / Post-Scan Dispatch
# --------------------------------------------------------------------------- #
def build_test_ocsf_finding() -> dict[str, Any]:
    """Construct a redacted synthetic OCSF 1.3.0 Security Finding (`is_test=True`)."""
    synthetic_finding = {
        "rule_id": "AISPM-SIEM-TEST",
        "title": "Truvan AI SIEM Integration Connectivity Test",
        "severity": "INFO",
        "passed": False,
        "evidence": "Synthetic OCSF 1.3.0 test finding generated by AI-SPM Connector.",
        "finding_type": "CONNECTIVITY_TEST",
    }
    synthetic_workload = {
        "id": "truvanai-connector-test",
        "name": "truvanai-connector-test",
        "resource_id": "truvanai-connector-test",
        "resource_type": "truvanai.connector/test",
        "cloud": "azure",
        "location": "global",
        "workload_kind": "CONTROL_PLANE_TEST",
        "is_agent": False,
    }
    return build_ocsf_finding(synthetic_finding, synthetic_workload, is_test=True)


def get_siem_sink_configuration() -> dict[str, dict[str, Any]]:
    """Return non-secret configuration/isolation status for each supported SIEM sink."""
    wh_url = os.getenv("CONNECTOR_WEBHOOK_URL", "").strip()
    wh_sec = os.getenv("CONNECTOR_WEBHOOK_SECRET", "").strip()

    dce_url = os.getenv("SENTINEL_DCE_URL", "").strip()
    dcr_id = os.getenv("SENTINEL_DCR_IMMUTABLE_ID", "").strip()
    ten_id = (os.getenv("SENTINEL_PUSH_TENANT_ID", "") or os.getenv("CONNECTOR_TENANT_ID", "")).strip()
    push_cid = os.getenv("SENTINEL_PUSH_CLIENT_ID", "").strip()
    push_sec = os.getenv("SENTINEL_PUSH_CLIENT_SECRET", "").strip()
    ro_cid = os.getenv("CONNECTOR_CLIENT_ID", "").strip()
    identity_isolated = bool(push_cid and (not ro_cid or push_cid.lower() != ro_cid.lower()))

    splunk_url = os.getenv("SPLUNK_HEC_URL", "").strip()
    splunk_tok = os.getenv("SPLUNK_HEC_TOKEN", "").strip()

    return {
        "webhook": {"configured": bool(wh_url and wh_sec)},
        "sentinel_dcr": {
            "configured": bool(dce_url and dcr_id and ten_id and push_cid and push_sec and identity_isolated),
            "identity_isolated": identity_isolated,
        },
        "splunk_hec": {"configured": bool(splunk_url and splunk_tok)},
    }


def _instantiate_enabled_sinks(
    *,
    enabled_sinks: dict[str, bool] | None = None,
    allow_insecure_local_for_tests: bool = False,
) -> tuple[list[Any], list[dict[str, Any]]]:
    toggles = enabled_sinks or {}
    sinks: list[Any] = []
    init_errors: list[dict[str, Any]] = []

    specs = (
        ("webhook", WebhookSink.from_env),
        ("sentinel_dcr", SentinelDcrSink.from_env),
        ("splunk_hec", SplunkHecSink.from_env),
    )
    for key, factory in specs:
        if enabled_sinks is not None and not toggles.get(key, False):
            continue
        try:
            sink = factory(allow_insecure_local_for_tests=allow_insecure_local_for_tests)
            if sink is not None:
                sinks.append(sink)
        except SiemPushError as exc:
            init_errors.append(
                {
                    "sink": key,
                    "pushed": 0,
                    "skipped": 0,
                    "failed": 1,
                    "status_codes": [],
                    "errors": [str(exc)],
                }
            )
    return sinks, init_errors


def push_events_to_sinks(
    events: Sequence[dict[str, Any]],
    *,
    enabled_sinks: dict[str, bool] | None = None,
    watermark_store: SiemPushWatermarkStore | None = None,
    allow_insecure_local_for_tests: bool = False,
) -> dict[str, Any]:
    """Dispatch OCSF 1.3.0 events to all enabled, configured sinks."""
    sinks, results = _instantiate_enabled_sinks(
        enabled_sinks=enabled_sinks,
        allow_insecure_local_for_tests=allow_insecure_local_for_tests,
    )
    for sink in sinks:
        results.append(sink.push(events, watermark_store=watermark_store))
    return {
        "events_count": len(events),
        "results": results,
    }


def push_summary_to_siem(
    summary: Any,
    *,
    enabled_sinks: dict[str, bool] | None = None,
    watermark_store: SiemPushWatermarkStore | None = None,
    allow_insecure_local_for_tests: bool = False,
) -> dict[str, Any]:
    """Extract pushable OCSF 1.3.0 findings from `summary` and push to configured sinks."""
    events = extract_pushable_findings(summary)
    store = watermark_store if watermark_store is not None else SiemPushWatermarkStore()
    return push_events_to_sinks(
        events,
        enabled_sinks=enabled_sinks,
        watermark_store=store,
        allow_insecure_local_for_tests=allow_insecure_local_for_tests,
    )


def dispatch_test_finding(
    *,
    enabled_sinks: dict[str, bool] | None = None,
    allow_insecure_local_for_tests: bool = False,
) -> dict[str, Any]:
    """Dispatch a single synthetic redacted OCSF 1.3.0 test finding (`is_test=True`)."""
    event = build_test_ocsf_finding()
    return push_events_to_sinks(
        [event],
        enabled_sinks=enabled_sinks,
        watermark_store=None,
        allow_insecure_local_for_tests=allow_insecure_local_for_tests,
    )
