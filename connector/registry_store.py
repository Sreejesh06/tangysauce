"""
Step-2 IaC Validation & 72-Hour SLA AI Registry Store (`connector/registry_store.py`).

Maintains a registry (local SQLite by default, PostgreSQL when
`CONNECTOR_DATABASE_URL` / `DATABASE_URL` is a postgres URL) of discovered AI workloads, validates them
against Bicep/Terraform/IaC declarations, evaluates governance state with a 72-hour grace clock,
tracks stakeholder triage actions (`APPROVE`, `ASSIGN_OWNER`, `RETIRE`, `FLAG_SHADOW`, `REJECT`),
and flags overdue unassigned/unregistered workloads.
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
import threading
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field

import config
import registry
from analyzer.iac_drift import evaluate_iac_drift
from collectors.iac_core import match_declarations
from config import DEFAULT_DATA_DIR
from db import StorageBackend, adapt_sql, open_db_connection, resolve_backend
from models import DiscoveredWorkload, PostureSummary

DEFAULT_REGISTRY_DB_FILE = DEFAULT_DATA_DIR / "ai_registry.sqlite3"
DEFAULT_SLA_HOURS = 72

_BICEP_RESOURCE_HEADER_RE = re.compile(
    r"^\s*resource\s+([A-Za-z_][A-Za-z0-9_]*)\s+'([^'@]+)@[^']+'\s*(?:existing\s*)?="
)
_BICEP_NAME_RE = re.compile(r"^\s*name\s*:\s*'([^']+)'")

_TF_RESOURCE_HEADER_RE = re.compile(
    r'^\s*resource\s+"([^"]+)"\s+"([A-Za-z_][A-Za-z0-9_-]*)"\s*\{'
)
_TF_ATTR_NAME_RE = re.compile(
    r'^\s*(name|display_name|service_id|engine_id|data_store_id|template_id|cluster_id|gateway_id|instance_id|function_id|processor_id|dataset_id|model_id|repository_id)\s*=\s*"([^"]+)"'
)
_TF_ID_PREFERENCE: tuple[str, ...] = (
    "name",
    "service_id",
    "engine_id",
    "data_store_id",
    "template_id",
    "cluster_id",
    "gateway_id",
    "instance_id",
    "function_id",
    "processor_id",
    "dataset_id",
    "model_id",
    "repository_id",
    "display_name",
)
_TF_TYPE_ALIASES: dict[str, str] = {
    "google_cloud_run_v2_service": "run.googleapis.com/service",
    "google_cloud_run_service": "run.googleapis.com/service",
    "google_cloud_run_v2_job": "run.googleapis.com/job",
    "google_cloudfunctions2_function": "cloudfunctions.googleapis.com/function",
    "google_cloudfunctions_function": "cloudfunctions.googleapis.com/cloudfunction",
    "google_vertex_ai_reasoning_engine": "aiplatform.googleapis.com/reasoningengine",
    "google_vertex_ai_endpoint": "aiplatform.googleapis.com/endpoint",
    "google_vertex_ai_index_endpoint": "aiplatform.googleapis.com/indexendpoint",
    "google_vertex_ai_index": "aiplatform.googleapis.com/index",
    "google_vertex_ai_dataset": "aiplatform.googleapis.com/dataset",
    "google_vertex_ai_featurestore": "aiplatform.googleapis.com/featurestore",
    "google_vertex_ai_feature_online_store": "aiplatform.googleapis.com/featureonlinestore",
    "google_notebooks_instance": "notebooks.googleapis.com/instance",
    "google_workbench_instance": "notebooks.googleapis.com/instance",
    "google_dialogflow_cx_agent": "dialogflow.googleapis.com/agent",
    "google_document_ai_processor": "documentai.googleapis.com/processor",
    "google_bigquery_table": "bigquery.googleapis.com/model",
    "google_artifact_registry_repository": "artifactregistry.googleapis.com/repository",
    "google_container_cluster": "container.googleapis.com/cluster",
    "google_compute_instance": "compute.googleapis.com/instance",
    "google_discovery_engine_search_engine": "discoveryengine.googleapis.com/engine",
    "google_discovery_engine_chat_engine": "discoveryengine.googleapis.com/engine",
    "google_discovery_engine_data_store": "discoveryengine.googleapis.com/datastore",
    "google_model_armor_template": "modelarmor.googleapis.com/template",
    "google_apigateway_gateway": "apigateway.googleapis.com/gateway",
    "google_apigateway_api": "apigateway.googleapis.com/api",
    "google_apigee_organization": "apigee.googleapis.com/organization",
    # Azure (azurerm provider) -> lowercase ARM resource types, so Terraform-declared
    # Azure workloads match runtime ARM inventory the same way Bicep declarations do.
    "azurerm_cognitive_account": "microsoft.cognitiveservices/accounts",
    "azurerm_ai_services": "microsoft.cognitiveservices/accounts",
    "azurerm_cognitive_deployment": "microsoft.cognitiveservices/accounts/deployments",
    "azurerm_cognitive_account_project": "microsoft.cognitiveservices/accounts/projects",
    "azurerm_ai_foundry": "microsoft.machinelearningservices/workspaces",
    "azurerm_ai_foundry_project": "microsoft.machinelearningservices/workspaces",
    "azurerm_machine_learning_workspace": "microsoft.machinelearningservices/workspaces",
    "azurerm_machine_learning_compute_instance": "microsoft.machinelearningservices/workspaces/computes",
    "azurerm_machine_learning_compute_cluster": "microsoft.machinelearningservices/workspaces/computes",
    "azurerm_search_service": "microsoft.search/searchservices",
    "azurerm_container_app": "microsoft.app/containerapps",
    "azurerm_linux_function_app": "microsoft.web/sites",
    "azurerm_windows_function_app": "microsoft.web/sites",
    "azurerm_function_app": "microsoft.web/sites",
    "azurerm_linux_web_app": "microsoft.web/sites",
    "azurerm_windows_web_app": "microsoft.web/sites",
    "azurerm_api_management": "microsoft.apimanagement/service",
    "azurerm_container_registry": "microsoft.containerregistry/registries",
    "azurerm_kubernetes_cluster": "microsoft.containerservice/managedclusters",
    "azurerm_key_vault": "microsoft.keyvault/vaults",
    "azurerm_storage_account": "microsoft.storage/storageaccounts",
    "azurerm_postgresql_flexible_server": "microsoft.dbforpostgresql/flexibleservers",
    "azurerm_cosmosdb_account": "microsoft.documentdb/databaseaccounts",
    "azurerm_network_security_group": "microsoft.network/networksecuritygroups",
    "azurerm_firewall": "microsoft.network/azurefirewalls",
    "azurerm_private_endpoint": "microsoft.network/privateendpoints",
}

GovernanceState = Literal[
    "REGISTERED",
    "PROPOSED_APPROVED",
    "UNREGISTERED_IN_GRACE",
    "SHADOW",
    "ACCEPTED_SHADOW",
    "REJECTED",
    "RETIRED",
]
ShadowReason = Literal[
    "",
    "MANUALLY_FLAGGED",
    "SLA_EXPIRED_UNREGISTERED",
    "SLA_EXPIRED_NO_OWNER",
    "UNMATCHED_SHADOW",
    "WAIVER_ACCEPTED",
]
GraceReason = Literal["", "NO_OWNER", "AWAITING_REGISTRY", "AWAITING_APPROVAL", "SCM_COVERAGE_GAP"]
OwnerSource = Literal["", "tag", "triage", "registry", "iac"]
ValidationStatus = Literal["APPROVED_AI", "SHADOW_AI", "RETIRED", "REJECTED_AI", "PENDING_REVIEW"]
TriageAction = Literal[
    "APPROVE",
    "ASSIGN_OWNER",
    "RETIRE",
    "FLAG_SHADOW",
    "REJECT",
    "ACCEPT_SHADOW",
    "REVOKE",
    "REVALIDATE_DRIFT",
]

DEFAULT_PROPOSAL_SLA_HOURS = 120
DEFAULT_WAIVER_DAYS = 30
_BOT_ACTOR_TOKENS = ("[bot]", "github-actions", "gitlab-ci", "bitbucket-pipelines", "svc-", "service-account")

VALIDATION_STATUS_FOR_STATE: dict[GovernanceState, ValidationStatus] = {
    "REGISTERED": "APPROVED_AI",
    "PROPOSED_APPROVED": "PENDING_REVIEW",
    "RETIRED": "RETIRED",
    "REJECTED": "REJECTED_AI",
    "SHADOW": "SHADOW_AI",
    "ACCEPTED_SHADOW": "SHADOW_AI",
    "UNREGISTERED_IN_GRACE": "PENDING_REVIEW",
}

_MANUAL_TRIAGE_ACTIONS: frozenset[str] = frozenset(
    {"APPROVE", "ASSIGN_OWNER", "RETIRE", "FLAG_SHADOW", "REJECT", "ACCEPT_SHADOW", "REVOKE", "REVALIDATE_DRIFT"}
)
_HUMAN_DECISION_LOCK_ACTIONS: frozenset[str] = frozenset(
    {"APPROVE", "REJECT", "RETIRE", "FLAG_SHADOW", "ACCEPT_SHADOW", "REVOKE", "REVALIDATE_DRIFT"}
)
_RAW_TAG_SOURCES: tuple[str, ...] = (
    "gcp_resource",
    "arm_account",
    "arm_compute",
    "arm_ml_workspace",
    "arm_ml_endpoint",
    "aws_resource",
    "power_platform_agent",
)
_CREATED_BY_TAG_KEYS: frozenset[str] = frozenset({"created_by", "createdby"})
_GOVERNANCE_COLUMNS: tuple[tuple[str, str], ...] = (
    ("grace_started_at", "TEXT NOT NULL DEFAULT ''"),
    ("owner_source", "TEXT NOT NULL DEFAULT ''"),
    ("created_by_hint", "TEXT"),
    ("registry_evidence", "TEXT NOT NULL DEFAULT '[]'"),
    ("declared_status", "TEXT NOT NULL DEFAULT ''"),
    ("iac_drift_json", "TEXT NOT NULL DEFAULT '[]'"),
    ("resource_type", "TEXT NOT NULL DEFAULT ''"),
    ("reconciliation_state", "TEXT NOT NULL DEFAULT ''"),
    ("integrity_drift_state", "TEXT NOT NULL DEFAULT 'IN_SYNC'"),
    ("match_tier", "INTEGER"),
    ("match_confidence", "REAL NOT NULL DEFAULT 0.0"),
    ("coverage_level", "TEXT NOT NULL DEFAULT 'NONE'"),
    ("reconciliation_explanation_json", "TEXT NOT NULL DEFAULT '{}'"),
    ("approval_basis", "TEXT NOT NULL DEFAULT ''"),
    ("approval_ref", "TEXT NOT NULL DEFAULT ''"),
    ("approver", "TEXT NOT NULL DEFAULT ''"),
    ("approved_baseline_json", "TEXT NOT NULL DEFAULT '{}'"),
    ("change_pending_flag", "INTEGER NOT NULL DEFAULT 0"),
    ("change_pending_reasons_json", "TEXT NOT NULL DEFAULT '[]'"),
    ("waiver_expires_at", "TEXT NOT NULL DEFAULT ''"),
    ("ticket_ref", "TEXT NOT NULL DEFAULT ''"),
)


def owner_tag_registers_enabled() -> bool:
    """Return True only when operator explicitly opts into bare owner-tag auto-registration (default False)."""
    raw = os.getenv("AISPM_OWNER_TAG_REGISTERS", "false").strip().lower()
    return raw in {"true", "1", "yes"}


def is_bot_actor(actor: str) -> bool:
    low = str(actor or "").strip().lower()
    if not low:
        return True
    return any(tok in low for tok in _BOT_ACTOR_TOKENS) or low in {"bot", "system", "ci", "automation"}


class AmbiguousWorkloadError(ValueError):
    """Raised when an unqualified workload_id matches multiple workloads across clouds or tenants."""


class SoDViolationError(ValueError):
    """Raised when Separation of Duties blocks self-approval or non-human approvers in enforced mode."""


@dataclass(frozen=True)
class GovernanceDecision:
    governance_state: GovernanceState
    shadow_reason: ShadowReason
    grace_reason: GraceReason
    validation_status: ValidationStatus
    grace_started_at: str
    grace_ends_at: str
    hours_unassigned: float
    is_sla_overdue: bool


def evaluate_governance(
    *,
    triage_action: str,
    owner: str | None,
    owner_source: OwnerSource,
    registry_evidence: list[str] | tuple[str, ...],
    owner_tag_registers: bool,
    grace_started_at: str,
    sla_hours: int,
    reference_now: datetime,
    iac_matched: bool = False,
    declared_status: str = "",
    reconciliation_state: str = "",
    approval_basis: str = "",
    waiver_expires_at: str = "",
    has_positive_shadow: bool = False,
) -> GovernanceDecision:
    """Deterministically evaluate 3-axis governance state, reasons, legacy validation_status, and SLA."""
    ref_now = (
        reference_now.replace(tzinfo=timezone.utc)
        if reference_now.tzinfo is None
        else reference_now.astimezone(timezone.utc)
    )
    action = str(triage_action or "").strip().upper()
    has_manual_triage = action in _MANUAL_TRIAGE_ACTIONS
    decl_status = str(declared_status or "").strip().lower()
    recon = str(reconciliation_state or "").strip().upper()
    basis = str(approval_basis or "").strip().lower()
    has_owner = bool(owner and str(owner).strip())
    src: OwnerSource = owner_source if owner_source in {"", "tag", "triage", "registry", "iac"} else ""
    has_eng_evidence = bool(iac_matched) or any(
        str(item or "").strip().startswith(("iac:", "registry:", "cicd:")) or str(item or "").strip() == "iac"
        for item in (registry_evidence or ())
    )
    parsed_grace = _parse_utc(grace_started_at)
    grace_dt = parsed_grace if parsed_grace is not None else ref_now
    grace_iso = grace_started_at if parsed_grace is not None else ref_now.isoformat()
    effective_sla = max(1, int(sla_hours))
    grace_end_dt = grace_dt + timedelta(hours=effective_sla)
    elapsed_hours = round(max(0.0, (ref_now - grace_dt).total_seconds() / 3600.0), 2)

    state: GovernanceState
    shadow_reason: ShadowReason = ""
    grace_reason: GraceReason = ""
    grace_ends_at = ""
    hours_unassigned = 0.0
    is_sla_overdue = False

    # 1. Explicit human decisions (immutable across rescans; no rejection->shadow loop).
    if action == "RETIRE":
        state = "RETIRED"
    elif action in {"REJECT", "REVOKE"}:
        state = "REJECTED"
    elif action == "ACCEPT_SHADOW":
        exp_dt = _parse_utc(waiver_expires_at)
        if exp_dt is not None and ref_now >= exp_dt:
            state = "SHADOW"
            shadow_reason = "UNMATCHED_SHADOW"
            hours_unassigned = elapsed_hours
            is_sla_overdue = True
        else:
            state = "ACCEPTED_SHADOW"
            shadow_reason = "WAIVER_ACCEPTED"
    elif action == "FLAG_SHADOW":
        state = "SHADOW"
        shadow_reason = "MANUALLY_FLAGGED"
        hours_unassigned = 0.0 if has_owner else elapsed_hours
    elif action in {"APPROVE", "REVALIDATE_DRIFT"}:
        state = "REGISTERED"
    # 2. Declared register terminal/approved states (only when no overriding human decision).
    elif not has_manual_triage and decl_status == "rejected":
        state = "REJECTED"
    elif not has_manual_triage and decl_status == "retired":
        state = "RETIRED"
    elif basis == "policy":
        state = "REGISTERED"
    elif (not has_manual_triage or action == "ASSIGN_OWNER") and decl_status == "approved" and has_owner:
        state = "REGISTERED"
    # 3. Opt-in legacy bare owner-tag auto-registration (default OFF per ADR-015).
    elif owner_tag_registers and has_owner and src == "tag" and not recon:
        state = "REGISTERED"
    # 4. Engineering evidence (Tier-1/Tier-2 IaC/CI-CD/declared draft) -> PROPOSED_APPROVED (never auto-approved, never bypasses stealth shadow).
    elif not has_positive_shadow and not (decl_status == "approved" and not has_owner) and (
        recon in {"MATCHED_ENGINEERED_DETERMINISTIC", "MATCHED_ENGINEERED_STRUCTURAL", "INHERITED_CHILD"}
        or (recon == "MATCHED_DECLARED" and decl_status != "approved")
        or (not recon and has_eng_evidence)
    ):
        state = "PROPOSED_APPROVED"
        grace_reason = "AWAITING_APPROVAL"
        proposal_end = grace_dt + timedelta(hours=max(effective_sla, DEFAULT_PROPOSAL_SLA_HOURS))
        grace_ends_at = proposal_end.isoformat()
        hours_unassigned = 0.0 if has_owner else elapsed_hours
        is_sla_overdue = ref_now >= proposal_end
    # 5. Provider-managed implicit defaults are governed by access policy, not shadow IaC.
    elif recon == "PROVIDER_MANAGED_IMPLICIT":
        state = "PROPOSED_APPROVED"
        grace_reason = "AWAITING_APPROVAL"
    # 6. Symmetric SCM coverage guard: pause SLA clock for coverage gaps with no positive shadow signal.
    elif recon == "UNATTRIBUTED_COVERAGE_GAP" and not has_positive_shadow:
        state = "UNREGISTERED_IN_GRACE"
        grace_reason = "SCM_COVERAGE_GAP"
        hours_unassigned = elapsed_hours
        is_sla_overdue = False
    # 7. Positive shadow signal under unmatched state -> immediate SHADOW.
    elif has_positive_shadow and recon == "UNMATCHED_SHADOW":
        state = "SHADOW"
        shadow_reason = "UNMATCHED_SHADOW"
        hours_unassigned = elapsed_hours
        is_sla_overdue = True
    # 8. Unmatched asset under grace window -> UNREGISTERED_IN_GRACE; past grace -> SHADOW.
    elif ref_now < grace_end_dt:
        state = "UNREGISTERED_IN_GRACE"
        grace_reason = "NO_OWNER" if not has_owner else "AWAITING_REGISTRY"
        grace_ends_at = grace_end_dt.isoformat()
        hours_unassigned = elapsed_hours
    else:
        state = "SHADOW"
        shadow_reason = "SLA_EXPIRED_NO_OWNER" if not has_owner else "SLA_EXPIRED_UNREGISTERED"
        hours_unassigned = elapsed_hours
        is_sla_overdue = True

    return GovernanceDecision(
        governance_state=state,
        shadow_reason=shadow_reason,
        grace_reason=grace_reason,
        validation_status=VALIDATION_STATUS_FOR_STATE[state],
        grace_started_at=grace_iso,
        grace_ends_at=grace_ends_at,
        hours_unassigned=hours_unassigned,
        is_sla_overdue=is_sla_overdue,
    )


class RegistryTriageRequest(BaseModel):
    action: TriageAction
    owner: str = ""
    team: str = ""
    notes: str = ""
    actor: str = "security-reviewer"
    ticket_ref: str = ""
    waiver_days: int = DEFAULT_WAIVER_DAYS


class RegistryRecord(BaseModel):
    workload_id: str
    asset_id: str
    name: str
    workload_kind: str
    is_agent: bool
    iac_matched: bool
    iac_source: str
    validation_status: ValidationStatus
    triage_action: str
    owner: str | None = None
    team: str | None = None
    first_seen_at: str
    updated_at: str
    hours_unassigned: float
    sla_hours: int = DEFAULT_SLA_HOURS
    is_sla_overdue: bool = False
    retired_with_active_traffic: bool = False
    notes: str = ""
    governance_state: GovernanceState = "UNREGISTERED_IN_GRACE"
    shadow_reason: ShadowReason = ""
    grace_reason: GraceReason = ""
    grace_started_at: str = ""
    grace_ends_at: str = ""
    owner_source: OwnerSource = ""
    created_by_hint: str | None = None
    registry_evidence: list[str] = Field(default_factory=list)
    has_iac_drift: bool = False
    iac_drift: list[dict[str, Any]] = Field(default_factory=list)
    resource_type: str = ""
    reconciliation_state: str = ""
    integrity_drift_state: str = "IN_SYNC"
    match_tier: int | None = None
    match_confidence: float = 0.0
    coverage_level: str = "NONE"
    reconciliation_explanation: dict[str, Any] = Field(default_factory=dict)
    approval_basis: str = ""
    approval_ref: str = ""
    approver: str = ""
    approved_baseline: dict[str, Any] = Field(default_factory=dict)
    change_pending_flag: bool = False
    change_pending_reasons: list[str] = Field(default_factory=list)
    waiver_expires_at: str = ""
    ticket_ref: str = ""


def _parse_utc(ts: str | None) -> datetime | None:
    if not ts:
        return None
    raw = str(ts).strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(raw)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _normalize_ref_now(reference_now: datetime | None) -> datetime:
    if reference_now is None:
        return datetime.now(timezone.utc)
    if reference_now.tzinfo is None:
        return reference_now.replace(tzinfo=timezone.utc)
    return reference_now.astimezone(timezone.utc)


def _build_bicep_name_pattern(template_name: str) -> str:
    parts = re.split(r"\$\{[^}]+\}", template_name)
    escaped = "[A-Za-z0-9-]+".join(re.escape(p) for p in parts)
    return f"^{escaped}$"


def _rel_path(path: Path, root_dir: Path) -> str:
    try:
        return str(path.relative_to(root_dir))
    except ValueError:
        return str(path)


def _parse_bicep_file(bicep_path: Path, root_dir: Path) -> dict[str, dict[str, str]]:
    return parse_bicep_text(bicep_path.read_text(encoding="utf-8"), _rel_path(bicep_path, root_dir))


def _delegate_iac_core_local_declarations(text: str, rel_path: str, *, fmt: str) -> dict[str, dict[str, str]]:
    """Delegate local IaC parsing to canonical `collectors.iac_core` preserving legacy dict shape."""
    from collectors.iac_core import parse_compute_iac_files, parse_iac_files

    files = [{"path": rel_path, "text": text}]
    parsed = [*parse_iac_files(files), *parse_compute_iac_files(files)]
    out: dict[str, dict[str, str]] = {}
    for decl in parsed:
        name = str(decl.get("name") or "").strip()
        if not name:
            continue
        addr = str(decl.get("address") or "")
        symbol = addr.rsplit(".", 1)[-1] if "." in addr else addr
        line = decl.get("line")
        src = f"{rel_path}:{line}" if line else rel_path
        src_type = str(decl.get("source_type") or "").strip().lower()
        canon_type = str(decl.get("canonical_resource_type") or "").strip().lower()
        resolved_rt = _TF_TYPE_ALIASES.get(src_type, canon_type).lower()
        entry: dict[str, str] = {
            "symbol": symbol,
            "resource_type": resolved_rt,
            "template_name": name,
            "name_pattern": str(decl.get("name_pattern") or ""),
            "source": src,
            f"{fmt}_file": rel_path,
        }
        out[name] = entry
    return out


def parse_bicep_text(text: str, rel_path: str) -> dict[str, dict[str, str]]:
    """Extract named resource declarations from Bicep source text (delegates to `iac_core` first)."""
    declarations = _delegate_iac_core_local_declarations(text, rel_path, fmt="bicep")
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        m = _BICEP_RESOURCE_HEADER_RE.match(line)
        if not m:
            i += 1
            continue
        symbol = m.group(1)
        rtype = m.group(2)
        start_line = i + 1
        brace_depth = line.count("{") - line.count("}")
        block_lines = [line]
        j = i + 1
        while j < len(lines) and (brace_depth > 0 or "{" not in "".join(block_lines)):
            nxt = lines[j]
            block_lines.append(nxt)
            brace_depth += nxt.count("{") - nxt.count("}")
            j += 1
        template_name = ""
        for blk_line in block_lines[1:]:
            nm = _BICEP_NAME_RE.match(blk_line)
            if nm:
                template_name = nm.group(1)
                break
        if template_name and template_name not in declarations:
            declarations[template_name] = {
                "symbol": symbol,
                "resource_type": rtype.lower(),
                "template_name": template_name,
                "name_pattern": _build_bicep_name_pattern(template_name),
                "source": f"{rel_path}:{start_line}",
                "bicep_file": rel_path,
            }
        i = max(j, i + 1)
    return declarations


def _parse_tf_file(tf_path: Path, root_dir: Path) -> dict[str, dict[str, str]]:
    text = tf_path.read_text(encoding="utf-8")
    rel_path = _rel_path(tf_path, root_dir)
    if tf_path.name.endswith(".tf.json"):
        return parse_terraform_json(text, rel_path)
    return parse_terraform_hcl(text, rel_path)


def parse_terraform_hcl(text: str, rel_path: str) -> dict[str, dict[str, str]]:
    """Extract named resource declarations from Terraform HCL text (delegates to `iac_core` first)."""
    declarations = _delegate_iac_core_local_declarations(text, rel_path, fmt="tf")
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        m = _TF_RESOURCE_HEADER_RE.match(line)
        if not m:
            i += 1
            continue
        tf_type = m.group(1)
        symbol = m.group(2)
        start_line = i + 1
        brace_depth = line.count("{") - line.count("}")
        attrs_found: dict[str, str] = {}
        j = i + 1
        while j < len(lines) and brace_depth > 0:
            nxt = lines[j]
            if brace_depth == 1:
                nm = _TF_ATTR_NAME_RE.match(nxt)
                if nm:
                    attrs_found[nm.group(1)] = nm.group(2)
            brace_depth += nxt.count("{") - nxt.count("}")
            j += 1
        template_name = ""
        for pref_key in _TF_ID_PREFERENCE:
            if attrs_found.get(pref_key):
                template_name = attrs_found[pref_key]
                break
        if template_name:
            decl_entry = _tf_decl_entry(tf_type, symbol, template_name, f"{rel_path}:{start_line}", rel_path)
            declarations.setdefault(template_name, decl_entry)
            disp = attrs_found.get("display_name")
            if disp and disp != template_name and disp not in declarations:
                declarations[disp] = decl_entry
        i = max(j, i + 1)
    return declarations


def _tf_decl_entry(tf_type: str, symbol: str, template_name: str, source: str, rel_path: str) -> dict[str, str]:
    tf_lower = tf_type.lower()
    return {
        "symbol": symbol,
        "resource_type": _TF_TYPE_ALIASES.get(tf_lower, tf_lower),
        "tf_type": tf_lower,
        "template_name": template_name,
        "name_pattern": _build_bicep_name_pattern(template_name),
        "source": source,
        "bicep_file": rel_path,
    }


def _tf_pick_name(cfg: dict[str, Any]) -> str:
    for pref_key in _TF_ID_PREFERENCE:
        val = cfg.get(pref_key)
        if isinstance(val, str) and val:
            return val
    return ""


def parse_terraform_json(text: str, rel_path: str) -> dict[str, dict[str, str]]:
    """Extract declarations from `.tf.json` or `terraform show -json` plan text (no file I/O).

    Supports `{"resource": {type: {symbol: {...}}}}` (incl. the list-wrapped variant)
    and plan output `{"resource_changes": [{"type", "name", "change": {"after": {...}}}]}`.
    """
    declarations: dict[str, dict[str, str]] = {}
    try:
        raw = json.loads(text)
    except ValueError:
        return declarations
    if not isinstance(raw, dict):
        return declarations

    res_blocks = raw.get("resource")
    if isinstance(res_blocks, dict):
        res_blocks = [res_blocks]
    for res_block in res_blocks if isinstance(res_blocks, list) else []:
        if not isinstance(res_block, dict):
            continue
        for tf_type, entries in res_block.items():
            if not isinstance(entries, dict):
                continue
            for symbol, cfg in entries.items():
                if isinstance(cfg, list) and cfg and isinstance(cfg[0], dict):
                    cfg = cfg[0]
                if not isinstance(cfg, dict):
                    continue
                name = _tf_pick_name(cfg)
                if name:
                    declarations[name] = _tf_decl_entry(
                        str(tf_type), str(symbol), name, f"{rel_path}:tfjson", rel_path
                    )

    for rc in raw.get("resource_changes") or []:
        if not isinstance(rc, dict):
            continue
        after = (rc.get("change") or {}).get("after")
        if not isinstance(after, dict):
            continue
        name = _tf_pick_name(after)
        tf_type = str(rc.get("type") or "")
        if name and tf_type:
            declarations[name] = _tf_decl_entry(
                tf_type, str(rc.get("name") or name), name, f"{rel_path}:plan", rel_path
            )
    return declarations


_IAC_DECL_CACHE: dict[tuple[Any, ...], dict[str, dict[str, str]]] = {}


def _extract_sub_from_rid(resource_id: str, fallback: str) -> str:
    m = re.search(r"/subscriptions/([^/]+)", str(resource_id or ""), re.IGNORECASE)
    return m.group(1) if m else fallback


def _is_gcp_workload(w: DiscoveredWorkload) -> bool:
    if str(getattr(w, "cloud", "") or "").strip().lower() == "gcp":
        return True
    raw = w.raw_evidence or {}
    if "gcp_resource" in raw:
        return True
    rt = str(w.resource_type or "").lower()
    if "googleapis.com/" in rt:
        return True
    rid = str(w.resource_id or "")
    return rid.startswith("projects/") and "/subscriptions/" not in rid.lower()


def _workload_cloud(w: DiscoveredWorkload) -> str:
    if _is_gcp_workload(w):
        return "gcp"
    w_cloud = str(getattr(w, "cloud", "") or "").strip().lower()
    return w_cloud or "azure"


def _dict_field(raw: dict[str, Any], key: str) -> dict[str, Any]:
    val = raw.get(key)
    return val if isinstance(val, dict) else {}


def _extract_asset_id(w: DiscoveredWorkload, fallback_tenant: str) -> str:
    """Return `<cloud>:<tenant>:<id>` using the same tenant order as `cloud_adapters.*.tenant_and_scope`.

    Passports and assets are keyed by the normalizer through those adapters; if this differs, the UI
    shows one workload as two cards and triage misses. Vertex resource names carry the project
    number, so the explicit `project_id` must win over the resource-name segment.
    """
    w_cloud = str(getattr(w, "cloud", "") or "").strip().lower()
    raw = w.raw_evidence or {}
    if w_cloud and w_cloud not in ("azure", "gcp"):
        tenant = str(
            raw.get("project_id")
            or raw.get("account_id")
            or _dict_field(raw, "aws_resource").get("account_id")
            or ""
        ) or fallback_tenant
        return f"{w_cloud}:{tenant}:{w.id}"
    if _is_gcp_workload(w):
        m = re.search(r"projects/([^/]+)", str(w.resource_id or ""))
        pid = (
            str(raw.get("project_id") or "").strip()
            or str(_dict_field(raw, "gcp_resource").get("project_id") or "").strip()
            or (m.group(1) if m else "")
            or fallback_tenant
        )
        return f"gcp:{pid}:{w.id}"
    sub_id = _extract_sub_from_rid(w.resource_id, fallback_tenant)
    return f"azure:{sub_id}:{w.id}"


def _legacy_asset_id(w: DiscoveredWorkload, fallback_tenant: str) -> str:
    """The asset_id rule that earlier releases stored; used only to carry a renamed row forward."""
    w_cloud = str(getattr(w, "cloud", "") or "").lower()
    if w_cloud and w_cloud not in ("azure", "gcp"):
        raw = w.raw_evidence or {}
        tenant = str(raw.get("account_id") or raw.get("project_id") or "") or fallback_tenant
        return f"{w_cloud}:{tenant}:{w.id}"
    if _is_gcp_workload(w):
        m = re.search(r"projects/([^/]+)", str(w.resource_id or ""))
        pid = m.group(1) if m else fallback_tenant
        return f"gcp:{pid}:{w.id}"
    sub_id = _extract_sub_from_rid(w.resource_id, fallback_tenant)
    return f"azure:{sub_id}:{w.id}"


def _parse_asset_id(asset_id: str, fallback_wid: str = "") -> tuple[str, str]:
    """Return `(cloud, bare_workload_id)` parsed from `<cloud>:<tenant>:<wid>`."""
    parts = str(asset_id or "").split(":", 2)
    if len(parts) == 3 and parts[0]:
        return parts[0].lower(), parts[2]
    return "", fallback_wid


def _match_workload_in_summary(
    summary: PostureSummary, lookup_id: str
) -> tuple[DiscoveredWorkload | None, bool]:
    """Resolve `lookup_id` against `summary.workloads` by asset_id, `<cloud>:<id>`, or bare `id`."""
    for w in summary.workloads:
        if _extract_asset_id(w, summary.subscription_id) == lookup_id:
            return w, False
    if ":" in lookup_id:
        cloud_prefix, bare_candidate = lookup_id.split(":", 1)
        cloud_low = cloud_prefix.lower()
        cloud_matches = [
            w for w in summary.workloads if _workload_cloud(w) == cloud_low and w.id == bare_candidate
        ]
        if len(cloud_matches) == 1:
            return cloud_matches[0], False
        if len(cloud_matches) > 1:
            return None, True
    bare_matches = [w for w in summary.workloads if w.id == lookup_id]
    if len(bare_matches) == 1:
        return bare_matches[0], False
    if len(bare_matches) > 1:
        return None, True
    return None, False


def discover_iac_declarations(root_dir: Path | None = None) -> dict[str, dict[str, str]]:
    """Parse `AISPM_IAC_MANIFEST` JSON or an explicit/configured repo's IaC declarations (cached by mtime)."""
    manifest_env = os.getenv("AISPM_IAC_MANIFEST", "").strip()
    if manifest_env:
        manifest_path = Path(manifest_env)
        if manifest_path.is_file():
            try:
                m_stat = manifest_path.stat()
                m_key = ("manifest", str(manifest_path.resolve()), m_stat.st_mtime_ns, m_stat.st_size)
                if m_key in _IAC_DECL_CACHE:
                    return _IAC_DECL_CACHE[m_key]
                raw = json.loads(manifest_path.read_text(encoding="utf-8"))
                out: dict[str, dict[str, str]] = {}
                if isinstance(raw, dict):
                    items = raw.get("declarations") if isinstance(raw.get("declarations"), list) else None
                    if items is not None:
                        for entry in items:
                            if isinstance(entry, dict) and entry.get("name"):
                                k = str(entry["name"])
                                out[k] = {
                                    "symbol": str(entry.get("symbol", k)),
                                    "resource_type": str(entry.get("resource_type", "")).lower(),
                                    "template_name": k,
                                    "name_pattern": _build_bicep_name_pattern(k),
                                    "source": str(entry.get("source", str(manifest_path))),
                                    "bicep_file": str(entry.get("source", str(manifest_path))),
                                }
                    else:
                        for k, v in raw.items():
                            if isinstance(v, dict):
                                tname = str(v.get("template_name") or k)
                                out[str(k)] = {
                                    "symbol": str(v.get("symbol", k)),
                                    "resource_type": str(v.get("resource_type", "")).lower(),
                                    "template_name": tname,
                                    "name_pattern": str(v.get("name_pattern") or _build_bicep_name_pattern(tname)),
                                    "source": str(v.get("source", str(manifest_path))),
                                    "bicep_file": str(v.get("bicep_file", v.get("source", str(manifest_path)))),
                                }
                            elif isinstance(v, str):
                                out[str(k)] = {
                                    "symbol": str(k),
                                    "resource_type": "",
                                    "template_name": str(k),
                                    "name_pattern": _build_bicep_name_pattern(str(k)),
                                    "source": v,
                                    "bicep_file": v,
                                }
                elif isinstance(raw, list):
                    for entry in raw:
                        if isinstance(entry, dict) and entry.get("name"):
                            k = str(entry["name"])
                            out[k] = {
                                "symbol": str(entry.get("symbol", k)),
                                "resource_type": str(entry.get("resource_type", "")).lower(),
                                "template_name": k,
                                "name_pattern": _build_bicep_name_pattern(k),
                                "source": str(entry.get("source", str(manifest_path))),
                                "bicep_file": str(entry.get("source", str(manifest_path))),
                            }
                _IAC_DECL_CACHE[m_key] = out
                return out
            except (OSError, ValueError):
                pass

    effective_root: Path | None = None
    if root_dir is not None and str(root_dir).strip():
        effective_root = Path(root_dir).expanduser()
    else:
        effective_root = config.get_local_repo_path()

    if effective_root is None:
        from collectors.repo_scanner import discover_remote_iac_declarations

        return discover_remote_iac_declarations()

    infra_dir = effective_root / "infra"
    if infra_dir.is_dir():
        bicep_files = sorted(infra_dir.glob("*.bicep"))
        tf_files = sorted([*infra_dir.rglob("*.tf"), *infra_dir.rglob("*.tf.json")])
        arm_files = sorted(
            p
            for p in infra_dir.rglob("*.json")
            if not p.name.endswith(".tf.json") and p.name not in _NON_ARM_JSON_FILES
        )
    elif effective_root.is_dir():
        # No infra/ folder: walk the repository (vendored/build dirs pruned) for IaC files.
        from collectors.repo_scanner import _iter_repo_files

        repo_files = [fp for fp, _rel in _iter_repo_files(effective_root)]
        bicep_files = sorted(fp for fp in repo_files if fp.name.endswith(".bicep"))
        tf_files = sorted(fp for fp in repo_files if fp.name.endswith((".tf", ".tf.json")))
        arm_files = sorted(
            fp
            for fp in repo_files
            if fp.name.endswith(".json") and not fp.name.endswith(".tf.json") and fp.name not in _NON_ARM_JSON_FILES
        )
    else:
        from collectors.repo_scanner import discover_remote_iac_declarations

        return discover_remote_iac_declarations()
    iac_sig = tuple((str(p), p.stat().st_mtime_ns) for p in [*bicep_files, *tf_files, *arm_files])
    cache_key = ("iac", str(effective_root.resolve()), iac_sig)
    if cache_key in _IAC_DECL_CACHE:
        local = _IAC_DECL_CACHE[cache_key]
    else:
        local = {}
        for bicep_file in bicep_files:
            local.update(_parse_bicep_file(bicep_file, effective_root))
        for tf_file in tf_files:
            local.update(_parse_tf_file(tf_file, effective_root))
        for arm_file in arm_files:
            local.update(_parse_arm_file(arm_file, effective_root))
        _IAC_DECL_CACHE[cache_key] = local

    # Remote GitHub / Azure DevOps IaC (opt-in via env, TTL-cached in repo_scanner).
    from collectors.repo_scanner import discover_remote_iac_declarations

    declarations = dict(local)
    declarations.update(discover_remote_iac_declarations())
    return declarations


_NON_ARM_JSON_FILES = frozenset({"package.json", "package-lock.json", "tsconfig.json"})


def _parse_arm_file(arm_path: Path, root_dir: Path) -> dict[str, dict[str, str]]:
    from collectors.repo_scanner import parse_arm_template_json

    try:
        text = arm_path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return {}
    return parse_arm_template_json(text, _rel_path(arm_path, root_dir))


def match_iac_declaration(
    workload_name: str,
    resource_type: str,
    declarations: dict[str, dict[str, str]],
) -> dict[str, str] | None:
    """Match a runtime workload against parsed IaC declarations by exact or parameterized name."""
    if workload_name in declarations:
        return declarations[workload_name]

    rt_lower = (resource_type or "").lower()
    for decl in declarations.values():
        decl_rt = decl.get("resource_type", "").lower()
        if decl_rt and rt_lower and decl_rt != rt_lower:
            continue
        pattern = decl.get("name_pattern") or _build_bicep_name_pattern(decl.get("template_name", ""))
        if pattern and re.match(pattern, workload_name):
            return decl
    return None


def _iter_workload_tag_maps(w: DiscoveredWorkload) -> list[dict[str, str]]:
    maps: list[dict[str, str]] = []
    if w.tags:
        top = registry.normalize_tags_dict(w.tags)
        if top:
            maps.append(top)
    raw = w.raw_evidence or {}
    for src_key in _RAW_TAG_SOURCES:
        meta = raw.get(src_key)
        if not isinstance(meta, dict):
            continue
        for field in ("labels", "tags", "Tags"):
            tag_obj = meta.get(field)
            if tag_obj:
                norm = registry.normalize_tags_dict(tag_obj)
                if norm:
                    maps.append(norm)
    return maps


def _extract_tags_ownership(w: DiscoveredWorkload) -> tuple[str | None, str | None]:
    owner: str | None = None
    team: str | None = None
    for tag_map in _iter_workload_tag_maps(w):
        cand_owner, cand_team = registry.resolve_owner_team(tag_map)
        if owner is None and cand_owner:
            owner = cand_owner
        if team is None and cand_team:
            team = cand_team
        if owner and team:
            break
    return owner, team


def _extract_created_by_hint(w: DiscoveredWorkload) -> str | None:
    raw = w.raw_evidence or {}
    for src_key in _RAW_TAG_SOURCES:
        meta = raw.get(src_key)
        if not isinstance(meta, dict):
            continue
        for key in ("created_by", "createdBy"):
            val = meta.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
    audit = raw.get("activity_audit")
    if isinstance(audit, dict):
        for key in ("created_by", "createdBy"):
            val = audit.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
    for tag_map in _iter_workload_tag_maps(w):
        for tk, tv in tag_map.items():
            if str(tk).strip().lower() in _CREATED_BY_TAG_KEYS and tv.strip():
                return tv.strip()
    return None


def _dedupe_evidence(items: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        cleaned = str(item or "").strip()
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            out.append(cleaned)
    return out


def _parse_evidence_json(raw: Any) -> list[str]:
    if isinstance(raw, list):
        return _dedupe_evidence([str(x) for x in raw])
    if not isinstance(raw, str) or not raw.strip():
        return []
    try:
        parsed = json.loads(raw)
    except ValueError:
        return []
    if isinstance(parsed, list):
        return _dedupe_evidence([str(x) for x in parsed])
    return []


def _parse_json_dict(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        return dict(raw)
    try:
        parsed = json.loads(str(raw or "{}"))
    except ValueError:
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _parse_json_list(raw: Any) -> list[str]:
    if isinstance(raw, list):
        return [str(x) for x in raw]
    try:
        parsed = json.loads(str(raw or "[]"))
    except ValueError:
        return []
    return [str(x) for x in parsed] if isinstance(parsed, list) else []


def _risk_tier_for_workload(w: DiscoveredWorkload | None) -> str:
    if w is None:
        return "medium"
    if bool(getattr(w, "is_agent", False)) and bool(getattr(w, "public_endpoint", False)):
        return "high"
    rid = str(getattr(w, "resource_id", "") or "").lower()
    name = str(getattr(w, "name", "") or "").lower()
    if any(tok in name or tok in rid for tok in ("-prod", "_prod", "/prod/", "production")):
        return "high"
    if any(tok in name or tok in rid for tok in ("-dev", "_dev", "sandbox", "staging", "-test")):
        return "low"
    return "medium"


def _policy_matches(
    policy: dict[str, Any],
    *,
    reconciliation_state: str,
    match_tier: int | None,
    has_owner: bool,
    risk_tier: str,
    cloud: str,
    ref_now: datetime,
) -> bool:
    if not policy.get("enabled"):
        return False
    review_by = str(policy.get("review_by") or "").strip()
    if review_by:
        exp = _parse_utc(review_by)
        if exp is not None and ref_now >= exp:
            return False
    req_tier = int(policy.get("required_match_tier") or 1)
    if match_tier is None or match_tier > req_tier:
        return False
    if reconciliation_state not in {"MATCHED_ENGINEERED_DETERMINISTIC", "MATCHED_ENGINEERED_STRUCTURAL"}:
        return False
    if policy.get("owner_required") and not has_owner:
        return False
    rank = {"low": 1, "medium": 2, "high": 3, "critical": 4}
    max_risk = str(policy.get("max_risk_tier") or "medium").lower()
    if rank.get(risk_tier.lower(), 3) > rank.get(max_risk, 2):
        return False
    conds = policy.get("conditions") if isinstance(policy.get("conditions"), dict) else {}
    allowed_clouds = conds.get("clouds")
    if isinstance(allowed_clouds, list) and allowed_clouds:
        if cloud.lower() not in {str(c).lower() for c in allowed_clouds}:
            return False
    return True


def _parse_iac_drift_json(raw: Any) -> list[dict[str, Any]]:
    if isinstance(raw, list):
        return [item for item in raw if isinstance(item, dict)]
    if not isinstance(raw, str) or not raw.strip():
        return []
    try:
        parsed = json.loads(raw)
    except ValueError:
        return []
    if isinstance(parsed, list):
        return [item for item in parsed if isinstance(item, dict)]
    return []


def _format_extra_iac_source(decl: dict[str, Any]) -> str:
    repo_url = str(decl.get("repo_url") or "").strip()
    commit_sha = str(decl.get("commit_sha") or "").strip()
    file_path = str(decl.get("file_path") or "").strip()
    if repo_url and commit_sha:
        prefix = f"{repo_url}@{commit_sha}"
    elif repo_url:
        prefix = repo_url
    elif commit_sha:
        prefix = commit_sha
    else:
        prefix = ""
    if prefix and file_path:
        return f"{prefix}:{file_path}"
    return prefix or file_path


def _row_get(row: Any, key: str, default: Any = None) -> Any:
    try:
        return row[key]
    except (KeyError, IndexError, TypeError):
        return default


def _has_active_traffic(w: DiscoveredWorkload) -> bool:
    return bool(w.call_count_24h > 0 or w.traces or w.network_flows)


class AIRegistryStore:
    """Step-2 IaC validation and 72-hour SLA AI registry store (SQLite default, optional PostgreSQL)."""

    def __init__(
        self,
        db_path: Path | None = None,
        sla_hours: int = DEFAULT_SLA_HOURS,
        *,
        database_url: str | None = None,
    ) -> None:
        self.backend: StorageBackend
        self.backend, self.database_url = resolve_backend(db_path, database_url)
        self.db_path = Path(db_path) if db_path is not None else DEFAULT_REGISTRY_DB_FILE
        self.sla_hours = max(1, int(sla_hours))
        self._lock = threading.RLock()
        self._approval_policies_cache: list[dict[str, Any]] | None = None
        if self.backend == "sqlite":
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> Any:
        return open_db_connection(self.backend, database_url=self.database_url, db_path=self.db_path)

    def _sql(self, sql: str) -> str:
        return adapt_sql(sql, self.backend)

    def _init_schema(self) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS ai_registry (
                    workload_id TEXT PRIMARY KEY,
                    asset_id TEXT NOT NULL,
                    name TEXT NOT NULL,
                    workload_kind TEXT NOT NULL,
                    is_agent INTEGER NOT NULL,
                    iac_matched INTEGER NOT NULL,
                    iac_source TEXT NOT NULL,
                    validation_status TEXT NOT NULL,
                    triage_action TEXT NOT NULL,
                    owner TEXT,
                    team TEXT,
                    first_seen_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    sla_hours INTEGER NOT NULL,
                    retired_with_active_traffic INTEGER NOT NULL DEFAULT 0,
                    notes TEXT NOT NULL DEFAULT '',
                    actor TEXT NOT NULL DEFAULT 'system',
                    grace_started_at TEXT NOT NULL DEFAULT '',
                    owner_source TEXT NOT NULL DEFAULT '',
                    created_by_hint TEXT,
                    registry_evidence TEXT NOT NULL DEFAULT '[]',
                    declared_status TEXT NOT NULL DEFAULT '',
                    iac_drift_json TEXT NOT NULL DEFAULT '[]',
                    resource_type TEXT NOT NULL DEFAULT ''
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS scm_repo_snapshots (
                    snapshot_key TEXT PRIMARY KEY,
                    provider TEXT NOT NULL DEFAULT '',
                    org TEXT NOT NULL DEFAULT '',
                    repo_full_name TEXT NOT NULL DEFAULT '',
                    branch TEXT NOT NULL DEFAULT '',
                    commit_sha TEXT NOT NULL DEFAULT '',
                    archived INTEGER NOT NULL DEFAULT 0,
                    truncated INTEGER NOT NULL DEFAULT 0,
                    status TEXT NOT NULL DEFAULT 'ok',
                    scanned_at TEXT NOT NULL DEFAULT '',
                    payload_json TEXT NOT NULL DEFAULT '{}',
                    stale INTEGER NOT NULL DEFAULT 0
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS ai_registry_audit (
                    event_id TEXT PRIMARY KEY,
                    seq INTEGER NOT NULL UNIQUE,
                    at TEXT NOT NULL,
                    actor TEXT NOT NULL DEFAULT '',
                    asset_id TEXT NOT NULL DEFAULT '',
                    event_type TEXT NOT NULL,
                    from_state TEXT NOT NULL DEFAULT '',
                    to_state TEXT NOT NULL DEFAULT '',
                    detail_json TEXT NOT NULL DEFAULT '{}'
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS registry_stakeholders (
                    stakeholder_id TEXT PRIMARY KEY,
                    email TEXT NOT NULL,
                    display_name TEXT NOT NULL DEFAULT '',
                    role TEXT NOT NULL DEFAULT 'approver',
                    scope_clouds_json TEXT NOT NULL DEFAULT '[]',
                    risk_tiers_json TEXT NOT NULL DEFAULT '[]',
                    backup_email TEXT NOT NULL DEFAULT '',
                    active INTEGER NOT NULL DEFAULT 1,
                    updated_at TEXT NOT NULL DEFAULT ''
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS registry_approval_policies (
                    policy_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    conditions_json TEXT NOT NULL DEFAULT '{}',
                    max_risk_tier TEXT NOT NULL DEFAULT 'medium',
                    required_match_tier INTEGER NOT NULL DEFAULT 1,
                    owner_required INTEGER NOT NULL DEFAULT 1,
                    approved_by TEXT NOT NULL DEFAULT '',
                    review_by TEXT NOT NULL DEFAULT '',
                    enabled INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL DEFAULT '',
                    updated_at TEXT NOT NULL DEFAULT ''
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS registry_settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL DEFAULT '',
                    updated_at TEXT NOT NULL DEFAULT ''
                )
                """
            )
            self._migrate_governance_columns(conn)
            self._migrate_legacy_keys(conn)
            policy_rows = conn.execute(
                self._sql("SELECT * FROM registry_approval_policies ORDER BY name ASC")
            ).fetchall()
            self._approval_policies_cache = self._rows_to_approval_policies(policy_rows)
            conn.commit()

    def _migrate_governance_columns(self, conn: Any) -> None:
        """Add governance columns to pre-existing SQLite/PostgreSQL tables and run idempotent backfills."""
        if self.backend == "sqlite":
            col_rows = conn.execute("PRAGMA table_info(ai_registry)").fetchall()
            existing_cols = {str(r["name"]).lower() for r in col_rows}
        else:
            col_rows = conn.execute(
                "SELECT column_name FROM information_schema.columns "
                "WHERE table_name = 'ai_registry' AND table_schema = current_schema()"
            ).fetchall()
            existing_cols = {str(r["column_name"]).lower() for r in col_rows}

        for col_name, col_ddl in _GOVERNANCE_COLUMNS:
            if col_name not in existing_cols:
                if self.backend == "postgresql":
                    conn.execute(f"ALTER TABLE ai_registry ADD COLUMN IF NOT EXISTS {col_name} {col_ddl}")
                else:
                    try:
                        conn.execute(f"ALTER TABLE ai_registry ADD COLUMN {col_name} {col_ddl}")
                    except sqlite3.OperationalError as exc:
                        if "duplicate column name" not in str(exc).lower():
                            raise

        # Every backfill below is idempotent and runs on every init so an interrupted or
        # concurrent upgrade (where ALTER TABLE committed before UPDATEs) always finishes cleanly.
        upgrade_iso = datetime.now(timezone.utc).isoformat()
        conn.execute(
            self._sql(
                "UPDATE ai_registry SET grace_started_at = ? "
                "WHERE grace_started_at IS NULL OR grace_started_at = ''"
            ),
            (upgrade_iso,),
        )

        # Mark pre-existing owners as 'legacy'; first reconcile checks whether they came from created_by.
        conn.execute(
            "UPDATE ai_registry SET owner_source = 'legacy' "
            "WHERE owner IS NOT NULL AND owner != '' "
            "AND (owner_source IS NULL OR owner_source = '')"
        )

        conn.execute(
            "UPDATE ai_registry SET triage_action = 'RETIRE' "
            "WHERE validation_status = 'RETIRED' AND triage_action != 'RETIRE' "
            "AND (declared_status IS NULL OR declared_status != 'retired')"
        )

        # Rewrite older workflow rejections (stored as FLAG_SHADOW) to REJECT when latest workflow state is REJECTED.
        if self.backend == "sqlite":
            has_wf_table = (
                conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'ai_workflow_events'"
                ).fetchone()
                is not None
            )
        else:
            has_wf_table = (
                conn.execute(
                    "SELECT 1 FROM information_schema.tables "
                    "WHERE table_name = 'ai_workflow_events' AND table_schema = current_schema()"
                ).fetchone()
                is not None
            )
        if has_wf_table:
            flagged_rows = conn.execute(
                "SELECT workload_id, asset_id FROM ai_registry WHERE triage_action = 'FLAG_SHADOW'"
            ).fetchall()
            for r in flagged_rows:
                pk = str(r["workload_id"])
                aid = str(r["asset_id"] or "")
                _, bare = _parse_asset_id(aid, pk)
                keys = [k for k in dict.fromkeys((pk, aid)) if k]
                if bare and bare not in keys and not self._has_bare_id_collision(conn, bare):
                    keys.append(bare)
                if not keys:
                    continue
                marks = ", ".join("?" for _ in keys)
                latest = conn.execute(
                    self._sql(
                        f"SELECT to_state FROM ai_workflow_events "
                        f"WHERE workload_id IN ({marks}) ORDER BY seq DESC LIMIT 1"
                    ),
                    tuple(keys),
                ).fetchone()
                if latest is not None and str(latest["to_state"] or "").upper() == "REJECTED":
                    conn.execute(
                        self._sql(
                            "UPDATE ai_registry SET triage_action = 'REJECT', validation_status = 'REJECTED_AI' "
                            "WHERE workload_id = ?"
                        ),
                        (pk,),
                    )

        evidence_rows = conn.execute(
            "SELECT workload_id, triage_action, iac_matched, iac_source, registry_evidence "
            "FROM ai_registry "
            "WHERE (triage_action IN ('APPROVE', 'ASSIGN_OWNER') OR iac_matched != 0) "
            "AND (registry_evidence IS NULL OR registry_evidence = '' OR registry_evidence = '[]')"
        ).fetchall()
        for r in evidence_rows:
            ev = _parse_evidence_json(_row_get(r, "registry_evidence", "[]"))
            act = str(_row_get(r, "triage_action", "") or "")
            if act == "APPROVE":
                ev.append("triage:APPROVE")
            elif act == "ASSIGN_OWNER":
                ev.append("triage:ASSIGN_OWNER")
            if bool(_row_get(r, "iac_matched", 0)):
                src = str(_row_get(r, "iac_source", "") or "").strip()
                ev.append(f"iac:{src}" if src else "iac")
            ev = _dedupe_evidence(ev)
            if ev:
                conn.execute(
                    self._sql("UPDATE ai_registry SET registry_evidence = ? WHERE workload_id = ?"),
                    (json.dumps(ev), str(r["workload_id"])),
                )

    def _migrate_legacy_keys(self, conn: Any) -> None:
        """Upgrade legacy bare `workload_id` primary keys to cloud-qualified `asset_id` keys."""
        rows = conn.execute(
            "SELECT workload_id, asset_id FROM ai_registry WHERE workload_id != asset_id"
        ).fetchall()
        if not rows:
            return
        existing_pks = {
            str(r["workload_id"])
            for r in conn.execute("SELECT workload_id FROM ai_registry").fetchall()
        }
        for r in rows:
            old_pk = str(r["workload_id"])
            new_pk = str(r["asset_id"] or "").strip()
            if not new_pk or new_pk == old_pk or new_pk in existing_pks:
                continue
            conn.execute(
                self._sql("UPDATE ai_registry SET workload_id = ? WHERE workload_id = ?"),
                (new_pk, old_pk),
            )
            existing_pks.add(new_pk)

    def _row_to_record(
        self,
        row: Any,
        ref_now: datetime,
        *,
        public_workload_id: str | None = None,
    ) -> RegistryRecord:
        owner = str(row["owner"]) if row["owner"] else None
        team = str(row["team"]) if row["team"] else None
        sla_hours = int(row["sla_hours"])
        first_seen_at = str(row["first_seen_at"])
        triage_action = str(row["triage_action"])
        iac_matched = bool(row["iac_matched"])
        iac_source = str(row["iac_source"])
        raw_grace = str(_row_get(row, "grace_started_at", "") or "")
        grace_started_at = raw_grace or first_seen_at
        raw_owner_src = str(_row_get(row, "owner_source", "") or "")
        if raw_owner_src in {"", "tag", "triage", "registry", "iac"}:
            owner_source: OwnerSource = raw_owner_src  # type: ignore[assignment]
        elif raw_owner_src == "legacy":
            owner_source = "triage" if owner else ""
        else:
            owner_source = ""
        if owner and not owner_source:
            owner_source = "triage" if triage_action in _MANUAL_TRIAGE_ACTIONS else "tag"
        raw_hint = _row_get(row, "created_by_hint", None)
        created_by_hint = str(raw_hint) if raw_hint else None
        registry_evidence = _parse_evidence_json(_row_get(row, "registry_evidence", "[]"))
        iac_drift = _parse_iac_drift_json(_row_get(row, "iac_drift_json", "[]"))
        declared_status = str(_row_get(row, "declared_status", "") or "").strip().lower()
        reconciliation_state = str(_row_get(row, "reconciliation_state", "") or "")
        integrity_drift_state = str(_row_get(row, "integrity_drift_state", "IN_SYNC") or "IN_SYNC")
        raw_tier = _row_get(row, "match_tier", None)
        match_tier = int(raw_tier) if raw_tier is not None and str(raw_tier) != "" else None
        match_confidence = float(_row_get(row, "match_confidence", 0.0) or 0.0)
        coverage_level = str(_row_get(row, "coverage_level", "NONE") or "NONE")
        reconciliation_explanation = _parse_json_dict(_row_get(row, "reconciliation_explanation_json", "{}"))
        approval_basis = str(_row_get(row, "approval_basis", "") or "")
        approval_ref = str(_row_get(row, "approval_ref", "") or "")
        approver = str(_row_get(row, "approver", "") or "")
        approved_baseline = _parse_json_dict(_row_get(row, "approved_baseline_json", "{}"))
        change_pending_flag = bool(_row_get(row, "change_pending_flag", 0))
        change_pending_reasons = _parse_json_list(_row_get(row, "change_pending_reasons_json", "[]"))
        waiver_expires_at = str(_row_get(row, "waiver_expires_at", "") or "")
        ticket_ref = str(_row_get(row, "ticket_ref", "") or "")

        pos_shadow = bool(
            reconciliation_explanation.get("has_positive_shadow")
            or reconciliation_explanation.get("positive_shadow_reasons")
            or (
                reconciliation_state == "UNMATCHED_SHADOW"
                and any(
                    str(s) in {
                        "telemetry_shadow_signal",
                        "tag_policy_shadow",
                        "human_clickops_principal",
                        "untrusted_code_origin",
                        "iac_orphaned_zombie",
                    }
                    for s in (reconciliation_explanation.get("matched_signals") or [])
                )
            )
        )

        decision = evaluate_governance(
            triage_action=triage_action,
            owner=owner,
            owner_source=owner_source,
            registry_evidence=registry_evidence,
            owner_tag_registers=owner_tag_registers_enabled(),
            grace_started_at=grace_started_at,
            sla_hours=sla_hours,
            reference_now=ref_now,
            iac_matched=iac_matched,
            declared_status=declared_status,
            reconciliation_state=reconciliation_state,
            approval_basis=approval_basis,
            waiver_expires_at=waiver_expires_at,
            has_positive_shadow=pos_shadow,
        )

        asset_id = str(row["asset_id"])
        db_pk = str(row["workload_id"])
        if public_workload_id is None:
            _, bare = _parse_asset_id(asset_id, db_pk)
            public_workload_id = bare or db_pk
        return RegistryRecord(
            workload_id=public_workload_id,
            asset_id=asset_id,
            name=str(row["name"]),
            workload_kind=str(row["workload_kind"]),
            is_agent=bool(row["is_agent"]),
            iac_matched=iac_matched,
            iac_source=iac_source,
            validation_status=decision.validation_status,
            triage_action=triage_action,
            owner=owner,
            team=team,
            first_seen_at=first_seen_at,
            updated_at=str(row["updated_at"]),
            hours_unassigned=decision.hours_unassigned,
            sla_hours=sla_hours,
            is_sla_overdue=decision.is_sla_overdue,
            retired_with_active_traffic=bool(row["retired_with_active_traffic"]),
            notes=str(row["notes"] or ""),
            governance_state=decision.governance_state,
            shadow_reason=decision.shadow_reason,
            grace_reason=decision.grace_reason,
            grace_started_at=decision.grace_started_at,
            grace_ends_at=decision.grace_ends_at,
            owner_source=owner_source,
            created_by_hint=created_by_hint,
            registry_evidence=registry_evidence,
            has_iac_drift=bool(iac_drift),
            iac_drift=iac_drift,
            resource_type=str(_row_get(row, "resource_type", "") or ""),
            reconciliation_state=reconciliation_state,
            integrity_drift_state=integrity_drift_state,
            match_tier=match_tier,
            match_confidence=match_confidence,
            coverage_level=coverage_level,
            reconciliation_explanation=reconciliation_explanation,
            approval_basis=approval_basis,
            approval_ref=approval_ref,
            approver=approver,
            approved_baseline=approved_baseline,
            change_pending_flag=change_pending_flag,
            change_pending_reasons=change_pending_reasons,
            waiver_expires_at=waiver_expires_at,
            ticket_ref=ticket_ref,
        )

    def _has_bare_id_collision(self, conn: Any, bare_id: str) -> bool:
        if not bare_id:
            return False
        siblings = conn.execute(
            self._sql("SELECT workload_id, asset_id FROM ai_registry WHERE asset_id LIKE ?"),
            (f"%:{bare_id}",),
        ).fetchall()
        distinct_assets = {
            str(r["asset_id"])
            for r in siblings
            if _parse_asset_id(str(r["asset_id"]), str(r["workload_id"]))[1] == bare_id
        }
        return len(distinct_assets) > 1

    def _find_row_locked(self, conn: Any, lookup_id: str) -> tuple[Any | None, bool, bool]:
        """Find a row by PK, `asset_id`, `<cloud>:<id>`, or non-colliding bare `id`.

        Returns `(row, is_ambiguous, is_colliding)`.
        """
        row = conn.execute(
            self._sql("SELECT * FROM ai_registry WHERE workload_id = ?"),
            (lookup_id,),
        ).fetchone()
        if row is not None:
            _, bare = _parse_asset_id(str(row["asset_id"]), str(row["workload_id"]))
            return row, False, self._has_bare_id_collision(conn, bare)

        row = conn.execute(
            self._sql("SELECT * FROM ai_registry WHERE asset_id = ?"),
            (lookup_id,),
        ).fetchone()
        if row is not None:
            _, bare = _parse_asset_id(str(row["asset_id"]), str(row["workload_id"]))
            return row, False, self._has_bare_id_collision(conn, bare)

        if ":" in lookup_id:
            cloud_prefix, bare_candidate = lookup_id.split(":", 1)
            cloud_low = cloud_prefix.lower()
            candidates = conn.execute(
                self._sql("SELECT * FROM ai_registry WHERE asset_id LIKE ?"),
                (f"{cloud_low}:%:{bare_candidate}",),
            ).fetchall()
            matches = [
                r
                for r in candidates
                if _parse_asset_id(str(r["asset_id"]), str(r["workload_id"])) == (cloud_low, bare_candidate)
            ]
            if len(matches) == 1:
                return matches[0], False, self._has_bare_id_collision(conn, bare_candidate)
            if len(matches) > 1:
                return None, True, True

        candidates = conn.execute(
            self._sql("SELECT * FROM ai_registry WHERE asset_id LIKE ?"),
            (f"%:{lookup_id}",),
        ).fetchall()
        matches = [
            r
            for r in candidates
            if _parse_asset_id(str(r["asset_id"]), str(r["workload_id"]))[1] == lookup_id
        ]
        if len(matches) == 1:
            return matches[0], False, False
        if len(matches) > 1:
            return None, True, True
        return None, False, False

    def get_record(
        self,
        workload_id: str,
        *,
        reference_now: datetime | None = None,
    ) -> RegistryRecord | None:
        """Fetch a single registry record by `workload_id`, `<cloud>:<id>`, or `asset_id`."""
        ref_now = _normalize_ref_now(reference_now)
        with self._lock, self._connect() as conn:
            row, _ambiguous, colliding = self._find_row_locked(conn, workload_id)
        if row is None:
            return None
        db_pk = str(row["workload_id"])
        _, bare = _parse_asset_id(str(row["asset_id"]), db_pk)
        public_wid = db_pk if colliding else (bare or db_pk)
        return self._row_to_record(row, ref_now, public_workload_id=public_wid)

    def reconcile_posture(
        self,
        summary: PostureSummary,
        *,
        reference_now: datetime | None = None,
        root_dir: Path | None = None,
        extra_declarations: list[dict[str, Any]] | None = None,
        declared_by_asset: dict[str, dict[str, Any]] | None = None,
        match_outcomes: dict[str, Any] | None = None,
    ) -> list[RegistryRecord]:
        """Reconcile current discovered workloads against IaC, imported registry, and persisted triage state."""
        from engineering_matcher import compute_workload_baseline, diff_approval_baseline

        ref_now = _normalize_ref_now(reference_now)
        scanned_dt = _parse_utc(summary.scanned_at)
        seed_dt = scanned_dt if (scanned_dt is not None and scanned_dt <= ref_now) else ref_now
        seed_iso = seed_dt.isoformat()
        now_iso = ref_now.isoformat()
        tag_registers = owner_tag_registers_enabled()

        declarations = discover_iac_declarations(root_dir=root_dir)
        has_extra_decls_arg = extra_declarations is not None
        extra_decls = extra_declarations if isinstance(extra_declarations, list) else []
        has_declared_arg = declared_by_asset is not None
        declared_map = declared_by_asset if isinstance(declared_by_asset, dict) else {}
        outcomes_map = match_outcomes if isinstance(match_outcomes, dict) else {}
        active_policies = (
            list(self._approval_policies_cache)
            if self._approval_policies_cache is not None
            else self.list_approval_policies()
        )
        records: list[RegistryRecord] = []
        inserts: list[tuple[Any, ...]] = []
        updates: list[tuple[Any, ...]] = []
        key_migrations: list[tuple[str, str]] = []
        audit_events: list[dict[str, Any]] = []

        with self._lock, self._connect() as conn:
            existing_rows = conn.execute("SELECT * FROM ai_registry").fetchall()
            existing_by_id = {str(r["workload_id"]): r for r in existing_rows}
            existing_by_asset = {str(r["asset_id"]): r for r in existing_rows}

            workload_entries = [
                (w, _extract_asset_id(w, summary.subscription_id), _workload_cloud(w))
                for w in summary.workloads
            ]
            current_assets = {aid for _, aid, _ in workload_entries}
            legacy_key_counts: dict[str, int] = {}
            for w, _aid, _cloud in workload_entries:
                lk = _legacy_asset_id(w, summary.subscription_id)
                legacy_key_counts[lk] = legacy_key_counts.get(lk, 0) + 1

            matched_existing: list[Any | None] = []
            claimed_pks: set[str] = set()
            retired_old_assets: set[str] = set()
            for w, asset_id, w_cloud in workload_entries:
                existing = existing_by_id.get(asset_id)
                if existing is None:
                    existing = existing_by_asset.get(asset_id)
                if existing is None:
                    cand = existing_by_id.get(w.id)
                    if cand is not None:
                        cand_cloud, _ = _parse_asset_id(str(cand["asset_id"]), str(cand["workload_id"]))
                        if cand_cloud == w_cloud and str(cand["workload_id"]) not in claimed_pks:
                            existing = cand
                if existing is None:
                    # Carry a row forward only when it is THIS workload under the earlier key rule.
                    # Matching on cloud + bare id alone would hand one project's approval to a
                    # same-named workload in another project whenever the first was not scanned.
                    legacy = _legacy_asset_id(w, summary.subscription_id)
                    cand = existing_by_asset.get(legacy) if legacy != asset_id else None
                    if (
                        cand is not None
                        and legacy not in current_assets
                        and legacy_key_counts.get(legacy, 0) == 1
                        and str(cand["workload_id"]) not in claimed_pks
                    ):
                        existing = cand
                if existing is not None:
                    claimed_pks.add(str(existing["workload_id"]))
                    old_asset = str(existing["asset_id"])
                    if old_asset != asset_id:
                        retired_old_assets.add(old_asset)
                matched_existing.append(existing)

            bare_to_assets: dict[str, set[str]] = {}
            for r in existing_rows:
                r_asset = str(r["asset_id"])
                if r_asset in retired_old_assets:
                    continue
                _, r_bare = _parse_asset_id(r_asset, str(r["workload_id"]))
                if r_bare:
                    bare_to_assets.setdefault(r_bare, set()).add(r_asset)
            for w, w_asset, _w_cloud in workload_entries:
                bare_to_assets.setdefault(w.id, set()).add(w_asset)

            for (w, asset_id, w_cloud), existing in zip(workload_entries, matched_existing):
                db_key = asset_id
                public_wid = db_key if len(bare_to_assets.get(w.id, set())) > 1 else w.id

                extra_iac_evidence: list[str] = []
                extra_matched = False
                extra_src = ""
                matched_extra_decl: dict[str, Any] | None = None
                if has_extra_decls_arg and extra_decls:
                    extra_matches = match_declarations(
                        extra_decls,
                        cloud=w_cloud,
                        resource_type=w.resource_type,
                        name=w.name,
                    )
                    if extra_matches:
                        extra_matched = True
                        matched_extra_decl = extra_matches[0]
                        extra_src = _format_extra_iac_source(matched_extra_decl)
                        extra_iac_evidence.append(f"iac:{extra_src}" if extra_src else "iac")

                local_decl = match_iac_declaration(w.name, w.resource_type, declarations)
                local_src = str(local_decl["source"]) if local_decl is not None else ""
                local_iac_evidence = [f"iac:{local_src}" if local_src else "iac"] if local_decl is not None else []

                active_traffic = _has_active_traffic(w)
                tag_owner, tag_team = _extract_tags_ownership(w)
                iac_owner_hint = (
                    str(matched_extra_decl.get("owner_hint") or "").strip() or None
                    if matched_extra_decl is not None
                    else None
                )
                iac_team_hint = (
                    str(matched_extra_decl.get("team_hint") or "").strip() or None
                    if matched_extra_decl is not None
                    else None
                )
                created_by_hint = _extract_created_by_hint(w)
                row_changed = False

                raw_decl = declared_map.get(asset_id) if has_declared_arg else None
                decl_entry = raw_decl if isinstance(raw_decl, dict) else None
                if decl_entry is not None:
                    decl_status_in = str(decl_entry.get("declared_status") or "").strip().lower()
                    decl_source_in = str(decl_entry.get("source") or "").strip()
                    decl_owner_in = str(decl_entry.get("owner") or "").strip() or None
                    decl_team_in = str(decl_entry.get("team") or "").strip() or None
                    decl_evidence_in = (
                        [f"registry:{decl_source_in}" if decl_source_in else "registry"]
                        if decl_status_in == "approved"
                        else []
                    )
                else:
                    decl_status_in = ""
                    decl_owner_in = None
                    decl_team_in = None
                    decl_evidence_in = []

                if existing is None:
                    iac_matched = extra_matched or (local_decl is not None)
                    iac_source = extra_src or local_src
                    declared_status = decl_status_in
                    if decl_owner_in:
                        owner = decl_owner_in
                        owner_source: OwnerSource = "registry"
                    elif tag_owner:
                        owner = tag_owner
                        owner_source = "tag"
                    elif iac_owner_hint:
                        owner = iac_owner_hint
                        owner_source = "iac"
                    else:
                        owner = None
                        owner_source = ""
                    team = decl_team_in or tag_team or iac_team_hint
                    first_seen_at = seed_iso
                    # The clock starts when the registry learns of the workload, not when an
                    # (possibly old, cached) scan observed it: nobody could act before this.
                    grace_started_at = now_iso
                    sla_hours = self.sla_hours
                    notes = ""
                    triage_action = "PENDING_TRIAGE"
                    registry_evidence = _dedupe_evidence(
                        [*extra_iac_evidence, *local_iac_evidence, *decl_evidence_in]
                    )
                    iac_drift = (
                        list(outcome.iac_drift)
                        if (outcome := outcomes_map.get(asset_id)) is not None and outcome.iac_drift
                        else (evaluate_iac_drift(w, matched_extra_decl) if matched_extra_decl is not None else [])
                    )
                    has_iac_drift = bool(iac_drift)
                    iac_drift_json = json.dumps(iac_drift, sort_keys=True)
                    recon_state = outcome.reconciliation_state if outcome is not None else ""
                    m_tier = outcome.match_tier if outcome is not None else None
                    m_conf = float(outcome.match_confidence) if outcome is not None else 0.0
                    cov_level = outcome.coverage_level if outcome is not None else "NONE"
                    expl_dict = dict(outcome.explanation) if outcome is not None else {}
                    pos_shadow = (bool(outcome.has_positive_shadow) if outcome is not None else False) or bool(getattr(w, "is_shadow_ai", False))
                    if outcome is not None and outcome.iac_matched:
                        iac_matched = True
                        if outcome.iac_source:
                            iac_source = outcome.iac_source
                            registry_evidence = _dedupe_evidence([*registry_evidence, f"iac:{iac_source}"])
                    evidence_json = json.dumps(registry_evidence)

                    approval_basis = ""
                    approval_ref = ""
                    approver_val = ""
                    approved_baseline_dict: dict[str, Any] = {}
                    risk_tier = _risk_tier_for_workload(w)
                    if declared_status == "approved":
                        approval_basis = "client_registry"
                        approval_ref = str(decl_entry.get("entry_id") or "") if decl_entry else ""
                        approved_baseline_dict = compute_workload_baseline(
                            w,
                            matched_decl=(outcome.matched_declaration if outcome is not None else matched_extra_decl),
                            mcp_manifest_sha256=(outcome.mcp_manifest_sha256 if outcome is not None else ""),
                            risk_tier=risk_tier,
                            approver="client_registry",
                            approval_basis="client_registry",
                            approved_at=now_iso,
                        )
                    else:
                        for pol in active_policies:
                            if _policy_matches(
                                pol,
                                reconciliation_state=recon_state,
                                match_tier=m_tier,
                                has_owner=bool(owner),
                                risk_tier=risk_tier,
                                cloud=w_cloud,
                                ref_now=ref_now,
                            ):
                                approval_basis = "policy"
                                approval_ref = str(pol.get("policy_id") or "")
                                approver_val = f"policy:{approval_ref}"
                                approved_baseline_dict = compute_workload_baseline(
                                    w,
                                    matched_decl=(outcome.matched_declaration if outcome is not None else matched_extra_decl),
                                    mcp_manifest_sha256=(outcome.mcp_manifest_sha256 if outcome is not None else ""),
                                    risk_tier=risk_tier,
                                    approver=approver_val,
                                    approval_basis="policy",
                                    approved_at=now_iso,
                                )
                                audit_events.append({
                                    "actor": approver_val,
                                    "asset_id": asset_id,
                                    "event_type": "policy_approved",
                                    "from_state": "PROPOSED_APPROVED",
                                    "to_state": "REGISTERED",
                                    "detail": {"policy_id": approval_ref, "match_tier": m_tier, "risk_tier": risk_tier},
                                })
                                break

                    decision = evaluate_governance(
                        triage_action=triage_action,
                        owner=owner,
                        owner_source=owner_source,
                        registry_evidence=registry_evidence,
                        owner_tag_registers=tag_registers,
                        grace_started_at=grace_started_at,
                        sla_hours=sla_hours,
                        reference_now=ref_now,
                        iac_matched=iac_matched,
                        declared_status=declared_status,
                        reconciliation_state=recon_state,
                        approval_basis=approval_basis,
                        has_positive_shadow=pos_shadow,
                    )
                    val_status = decision.validation_status
                    retired_traffic = decision.governance_state == "RETIRED" and active_traffic
                    integrity_state = "IN_SYNC"
                    change_pending = False
                    change_reasons: list[str] = []
                    if decision.governance_state == "REJECTED":
                        integrity_state = "POLICY_VIOLATION_ACTIVE"
                    elif decision.governance_state == "RETIRED" and active_traffic:
                        integrity_state = "RESURRECTED"
                        change_pending = True
                        change_reasons = ["retired_workload_active_traffic"]
                    elif has_iac_drift:
                        integrity_state = "SUBSTANTIAL_MODIFICATION"
                        change_pending = True
                        change_reasons = [str(d.get("control") or "iac_drift") for d in iac_drift]
                    approved_baseline_json = json.dumps(approved_baseline_dict, sort_keys=True)
                    if pos_shadow and not expl_dict.get("has_positive_shadow"):
                        expl_dict = {**expl_dict, "has_positive_shadow": True}
                    expl_json = json.dumps(expl_dict, sort_keys=True)
                    change_reasons_json = json.dumps(change_reasons)
                    inserts.append(
                        (
                            db_key,
                            asset_id,
                            w.name,
                            w.workload_kind,
                            int(w.is_agent),
                            int(iac_matched),
                            iac_source,
                            val_status,
                            triage_action,
                            owner,
                            team,
                            first_seen_at,
                            now_iso,
                            sla_hours,
                            int(retired_traffic),
                            notes,
                            "system",
                            grace_started_at,
                            owner_source,
                            created_by_hint,
                            evidence_json,
                            declared_status,
                            iac_drift_json,
                            str(w.resource_type or ""),
                            recon_state,
                            integrity_state,
                            m_tier,
                            m_conf,
                            cov_level,
                            expl_json,
                            approval_basis,
                            approval_ref,
                            approver_val,
                            approved_baseline_json,
                            int(change_pending),
                            change_reasons_json,
                            "",
                            "",
                        )
                    )
                else:
                    existing_pk = str(existing["workload_id"])
                    if existing_pk != db_key and db_key not in existing_by_id:
                        key_migrations.append((db_key, existing_pk))
                        existing_by_id[db_key] = existing
                    target_pk = db_key if (existing_pk == db_key or db_key in existing_by_id) else existing_pk

                    existing_action = str(existing["triage_action"])
                    existing_status = str(existing["validation_status"])
                    existing_owner = str(existing["owner"]) if existing["owner"] else None
                    existing_team = str(existing["team"]) if existing["team"] else None
                    raw_osrc = str(_row_get(existing, "owner_source", "") or "")
                    first_seen_at = str(existing["first_seen_at"])
                    existing_grace_started_at = str(_row_get(existing, "grace_started_at", "") or "") or first_seen_at
                    existing_hint_raw = _row_get(existing, "created_by_hint", None)
                    existing_created_by_hint = str(existing_hint_raw) if existing_hint_raw else None
                    existing_evidence = _parse_evidence_json(_row_get(existing, "registry_evidence", "[]"))
                    existing_iac_drift = _parse_iac_drift_json(_row_get(existing, "iac_drift_json", "[]"))
                    existing_iac_drift_json = json.dumps(existing_iac_drift, sort_keys=True)
                    existing_declared_status = str(_row_get(existing, "declared_status", "") or "").strip().lower()
                    existing_resource_type = str(_row_get(existing, "resource_type", "") or "")
                    existing_recon_state = str(_row_get(existing, "reconciliation_state", "") or "")
                    existing_integrity_state = str(_row_get(existing, "integrity_drift_state", "IN_SYNC") or "IN_SYNC")
                    existing_match_tier = _row_get(existing, "match_tier", None)
                    existing_match_conf = float(_row_get(existing, "match_confidence", 0.0) or 0.0)
                    existing_cov_level = str(_row_get(existing, "coverage_level", "NONE") or "NONE")
                    existing_expl_json = str(_row_get(existing, "reconciliation_explanation_json", "{}") or "{}")
                    existing_approval_basis = str(_row_get(existing, "approval_basis", "") or "")
                    existing_approval_ref = str(_row_get(existing, "approval_ref", "") or "")
                    existing_approver = str(_row_get(existing, "approver", "") or "")
                    existing_baseline_dict = _parse_json_dict(_row_get(existing, "approved_baseline_json", "{}"))
                    existing_baseline_json = json.dumps(existing_baseline_dict, sort_keys=True)
                    existing_change_pending = bool(_row_get(existing, "change_pending_flag", 0))
                    existing_change_reasons_json = str(_row_get(existing, "change_pending_reasons_json", "[]") or "[]")
                    existing_waiver_exp = str(_row_get(existing, "waiver_expires_at", "") or "")
                    existing_ticket_ref = str(_row_get(existing, "ticket_ref", "") or "")
                    sla_hours = int(existing["sla_hours"])
                    notes = str(existing["notes"] or "")

                    if existing_action in _MANUAL_TRIAGE_ACTIONS:
                        triage_action = existing_action
                    else:
                        triage_action = "PENDING_TRIAGE"
                    has_manual_triage = triage_action in _MANUAL_TRIAGE_ACTIONS
                    declared_status = decl_status_in if has_declared_arg else existing_declared_status

                    grace_started_at = existing_grace_started_at
                    restarted_grace = False
                    if not has_declared_arg:
                        if raw_osrc == "legacy":
                            if (
                                existing_owner
                                and created_by_hint
                                and existing_owner.strip().lower() == created_by_hint.strip().lower()
                            ):
                                if tag_owner:
                                    owner = tag_owner
                                    owner_source = "tag"
                                    team = tag_team or existing_team or iac_team_hint
                                elif iac_owner_hint:
                                    owner = iac_owner_hint
                                    owner_source = "iac"
                                    team = iac_team_hint or existing_team or tag_team
                                else:
                                    owner = None
                                    owner_source = ""
                                    grace_started_at = now_iso
                                    restarted_grace = True
                                    team = existing_team or tag_team or iac_team_hint
                            elif existing_owner:
                                owner = existing_owner
                                owner_source = "triage"
                                team = existing_team or tag_team or iac_team_hint
                            elif tag_owner:
                                owner = tag_owner
                                owner_source = "tag"
                                team = existing_team or tag_team or iac_team_hint
                            elif iac_owner_hint:
                                owner = iac_owner_hint
                                owner_source = "iac"
                                team = existing_team or iac_team_hint
                            else:
                                owner = None
                                owner_source = ""
                                team = existing_team or tag_team or iac_team_hint
                        elif raw_osrc == "triage":
                            owner = existing_owner
                            owner_source = "triage" if owner else ""
                            team = existing_team or tag_team or iac_team_hint
                        elif raw_osrc == "registry":
                            # Caller did not supply declared_by_asset; preserve stored registry owner as-is.
                            owner = existing_owner
                            owner_source = "registry" if owner else ""
                            team = existing_team or tag_team or iac_team_hint
                        elif raw_osrc == "tag":
                            if tag_owner:
                                owner = tag_owner
                                owner_source = "tag"
                                team = tag_team or existing_team or iac_team_hint
                            elif iac_owner_hint:
                                owner = iac_owner_hint
                                owner_source = "iac"
                                team = iac_team_hint or existing_team
                            else:
                                owner = None
                                owner_source = ""
                                grace_started_at = now_iso
                                restarted_grace = True
                                team = existing_team or tag_team or iac_team_hint
                        elif raw_osrc == "iac":
                            if not has_extra_decls_arg:
                                # Caller did not supply repo declarations; preserve stored IaC owner as-is.
                                owner = existing_owner
                                owner_source = "iac" if owner else ""
                                team = existing_team or tag_team
                            elif tag_owner:
                                owner = tag_owner
                                owner_source = "tag"
                                team = tag_team or existing_team or iac_team_hint
                            elif iac_owner_hint:
                                owner = iac_owner_hint
                                owner_source = "iac"
                                team = iac_team_hint or existing_team
                            else:
                                owner = None
                                owner_source = ""
                                grace_started_at = now_iso
                                restarted_grace = True
                                team = existing_team or tag_team
                        else:
                            if existing_owner:
                                owner = existing_owner
                                owner_source = "triage" if has_manual_triage else "tag"
                                team = existing_team or tag_team or iac_team_hint
                            elif tag_owner:
                                owner = tag_owner
                                owner_source = "tag"
                                team = existing_team or tag_team or iac_team_hint
                            elif iac_owner_hint:
                                owner = iac_owner_hint
                                owner_source = "iac"
                                team = existing_team or iac_team_hint
                            else:
                                owner = None
                                owner_source = ""
                                team = existing_team or tag_team or iac_team_hint
                    else:
                        # Precedence: triage > imported registry > cloud tags > IaC owner hints.
                        if raw_osrc == "legacy":
                            if (
                                existing_owner
                                and created_by_hint
                                and existing_owner.strip().lower() == created_by_hint.strip().lower()
                            ):
                                if decl_owner_in:
                                    owner = decl_owner_in
                                    owner_source = "registry"
                                    team = decl_team_in or tag_team or existing_team or iac_team_hint
                                elif tag_owner:
                                    owner = tag_owner
                                    owner_source = "tag"
                                    team = tag_team or existing_team or iac_team_hint
                                elif iac_owner_hint:
                                    owner = iac_owner_hint
                                    owner_source = "iac"
                                    team = iac_team_hint or existing_team
                                else:
                                    owner = None
                                    owner_source = ""
                                    grace_started_at = now_iso
                                    restarted_grace = True
                                    team = existing_team or tag_team
                            elif existing_owner:
                                owner = existing_owner
                                owner_source = "triage"
                                team = existing_team or decl_team_in or tag_team or iac_team_hint
                            elif decl_owner_in:
                                owner = decl_owner_in
                                owner_source = "registry"
                                team = decl_team_in or tag_team or existing_team or iac_team_hint
                            elif tag_owner:
                                owner = tag_owner
                                owner_source = "tag"
                                team = tag_team or existing_team or iac_team_hint
                            elif iac_owner_hint:
                                owner = iac_owner_hint
                                owner_source = "iac"
                                team = iac_team_hint or existing_team
                            else:
                                owner = None
                                owner_source = ""
                                team = existing_team or tag_team
                        elif raw_osrc == "triage":
                            owner = existing_owner
                            owner_source = "triage" if owner else ""
                            team = existing_team or decl_team_in or tag_team or iac_team_hint
                        elif raw_osrc == "registry":
                            if decl_owner_in:
                                owner = decl_owner_in
                                owner_source = "registry"
                                team = (existing_team or decl_team_in or tag_team or iac_team_hint) if has_manual_triage else (decl_team_in or tag_team or iac_team_hint)
                            elif tag_owner:
                                owner = tag_owner
                                owner_source = "tag"
                                team = tag_team or decl_team_in or iac_team_hint
                            elif iac_owner_hint:
                                owner = iac_owner_hint
                                owner_source = "iac"
                                team = decl_team_in or iac_team_hint or (existing_team if has_manual_triage else None)
                            else:
                                owner = None
                                owner_source = ""
                                grace_started_at = now_iso
                                restarted_grace = True
                                team = decl_team_in or (existing_team if has_manual_triage else tag_team)
                        elif raw_osrc == "tag":
                            if decl_owner_in:
                                owner = decl_owner_in
                                owner_source = "registry"
                                team = decl_team_in or tag_team or existing_team or iac_team_hint
                            elif tag_owner:
                                owner = tag_owner
                                owner_source = "tag"
                                team = tag_team or decl_team_in or existing_team or iac_team_hint
                            elif iac_owner_hint:
                                owner = iac_owner_hint
                                owner_source = "iac"
                                team = decl_team_in or iac_team_hint or existing_team
                            else:
                                owner = None
                                owner_source = ""
                                grace_started_at = now_iso
                                restarted_grace = True
                                team = decl_team_in or existing_team
                        elif raw_osrc == "iac":
                            if has_manual_triage and existing_owner:
                                owner = existing_owner
                                owner_source = "triage"
                                team = existing_team or decl_team_in or tag_team or iac_team_hint
                            elif decl_owner_in:
                                owner = decl_owner_in
                                owner_source = "registry"
                                team = decl_team_in or tag_team or existing_team or iac_team_hint
                            elif not has_extra_decls_arg:
                                # Caller did not supply repo declarations; preserve stored IaC owner as-is.
                                owner = existing_owner
                                owner_source = "iac" if owner else ""
                                team = existing_team or decl_team_in or tag_team
                            elif tag_owner:
                                owner = tag_owner
                                owner_source = "tag"
                                team = tag_team or decl_team_in or existing_team or iac_team_hint
                            elif iac_owner_hint:
                                owner = iac_owner_hint
                                owner_source = "iac"
                                team = decl_team_in or iac_team_hint or existing_team
                            else:
                                owner = None
                                owner_source = ""
                                grace_started_at = now_iso
                                restarted_grace = True
                                team = decl_team_in or existing_team
                        else:
                            if existing_owner:
                                if has_manual_triage:
                                    owner = existing_owner
                                    owner_source = "triage"
                                    team = existing_team or decl_team_in or tag_team or iac_team_hint
                                elif decl_owner_in:
                                    owner = decl_owner_in
                                    owner_source = "registry"
                                    team = decl_team_in or tag_team or existing_team or iac_team_hint
                                else:
                                    owner = existing_owner
                                    owner_source = "tag"
                                    team = existing_team or decl_team_in or tag_team or iac_team_hint
                            elif decl_owner_in:
                                owner = decl_owner_in
                                owner_source = "registry"
                                team = decl_team_in or tag_team or existing_team or iac_team_hint
                            elif tag_owner:
                                owner = tag_owner
                                owner_source = "tag"
                                team = tag_team or decl_team_in or existing_team or iac_team_hint
                            elif iac_owner_hint:
                                owner = iac_owner_hint
                                owner_source = "iac"
                                team = decl_team_in or iac_team_hint or existing_team
                            else:
                                owner = None
                                owner_source = ""
                                team = decl_team_in or existing_team or tag_team

                    non_iac_evidence = [e for e in existing_evidence if not e.startswith("iac:") and e != "iac"]
                    had_registry_evidence = any(
                        e.startswith("registry:") or e == "registry" for e in non_iac_evidence
                    )
                    if has_declared_arg:
                        non_iac_evidence = [
                            e for e in non_iac_evidence if not e.startswith("registry:") and e != "registry"
                        ]
                        non_iac_evidence.extend(decl_evidence_in)
                    if triage_action == "APPROVE" and "triage:APPROVE" not in non_iac_evidence:
                        non_iac_evidence.append("triage:APPROVE")
                    elif triage_action == "ASSIGN_OWNER" and "triage:ASSIGN_OWNER" not in non_iac_evidence:
                        non_iac_evidence.append("triage:ASSIGN_OWNER")

                    if has_extra_decls_arg:
                        iac_matched = extra_matched or (local_decl is not None)
                        iac_source = extra_src or local_src
                        iac_evidence = _dedupe_evidence([*extra_iac_evidence, *local_iac_evidence])
                        iac_drift = evaluate_iac_drift(w, matched_extra_decl) if matched_extra_decl is not None else []
                    else:
                        # Caller did not supply repository declarations; keep stored iac: evidence & match info.
                        stored_iac_evidence = [e for e in existing_evidence if e.startswith("iac:") or e == "iac"]
                        iac_evidence = _dedupe_evidence([*stored_iac_evidence, *local_iac_evidence])
                        iac_matched = (
                            (local_decl is not None)
                            or bool(existing["iac_matched"])
                            or bool(stored_iac_evidence)
                        )
                        iac_source = str(existing["iac_source"] or "") or local_src
                        iac_drift = existing_iac_drift
                    has_iac_drift = bool(iac_drift)
                    iac_drift_json = json.dumps(iac_drift, sort_keys=True)

                    registry_evidence = _dedupe_evidence([*non_iac_evidence, *iac_evidence])
                    evidence_json = json.dumps(registry_evidence)
                    existing_evidence_json = json.dumps(existing_evidence)

                    if has_declared_arg and not restarted_grace and not has_manual_triage:
                        if existing_declared_status in {"rejected", "retired"} and declared_status not in {
                            "rejected",
                            "retired",
                        }:
                            grace_started_at = now_iso
                        elif had_registry_evidence and not decl_evidence_in:
                            has_remaining_evidence = bool(iac_matched) or any(
                                str(item or "").strip() for item in registry_evidence
                            )
                            still_registered = bool(owner and owner.strip()) and (
                                has_remaining_evidence or (owner_source == "tag" and tag_registers)
                            )
                            if not still_registered:
                                grace_started_at = now_iso

                    outcome = outcomes_map.get(asset_id)
                    if outcome is not None:
                        recon_state = outcome.reconciliation_state
                        m_tier = outcome.match_tier
                        m_conf = float(outcome.match_confidence)
                        cov_level = outcome.coverage_level
                        expl_dict = dict(outcome.explanation)
                        pos_shadow = bool(outcome.has_positive_shadow) or bool(getattr(w, "is_shadow_ai", False))
                        preserve_stored_iac = (
                            not outcome.iac_matched
                            and cov_level == "NONE"
                            and bool(existing["iac_matched"])
                        )
                        if preserve_stored_iac:
                            iac_matched = True
                            iac_source = str(existing["iac_source"] or "") or local_src
                            stored_iac_ev = [e for e in existing_evidence if e.startswith("iac:") or e == "iac"]
                            registry_evidence = _dedupe_evidence([*non_iac_evidence, *stored_iac_ev, *local_iac_evidence])
                            evidence_json = json.dumps(registry_evidence)
                            iac_drift = existing_iac_drift
                            has_iac_drift = bool(iac_drift)
                            iac_drift_json = json.dumps(iac_drift, sort_keys=True)
                            if existing_recon_state:
                                recon_state = existing_recon_state
                                m_tier = int(existing_match_tier) if existing_match_tier is not None and str(existing_match_tier) != "" else None
                                m_conf = existing_match_conf
                                expl_dict = _parse_json_dict(existing_expl_json)
                        else:
                            iac_matched = bool(outcome.iac_matched) or (local_decl is not None)
                            if outcome.iac_matched and outcome.iac_source:
                                iac_source = outcome.iac_source
                                registry_evidence = _dedupe_evidence([*non_iac_evidence, f"iac:{iac_source}", *local_iac_evidence])
                                evidence_json = json.dumps(registry_evidence)
                            elif not outcome.iac_matched and local_decl is None:
                                iac_source = ""
                                registry_evidence = _dedupe_evidence(non_iac_evidence)
                                evidence_json = json.dumps(registry_evidence)
                            iac_drift = list(outcome.iac_drift) if outcome.iac_drift else []
                            has_iac_drift = bool(iac_drift)
                            iac_drift_json = json.dumps(iac_drift, sort_keys=True)
                    else:
                        recon_state = existing_recon_state
                        m_tier = int(existing_match_tier) if existing_match_tier is not None and str(existing_match_tier) != "" else None
                        m_conf = existing_match_conf
                        cov_level = existing_cov_level
                        expl_dict = _parse_json_dict(existing_expl_json)
                        pos_shadow = bool(getattr(w, "is_shadow_ai", False))

                    approval_basis = existing_approval_basis
                    approval_ref = existing_approval_ref
                    approver_val = existing_approver
                    approved_baseline_dict = dict(existing_baseline_dict)
                    risk_tier = _risk_tier_for_workload(w)
                    # Human decision immutability: only apply policy/declared auto-basis when unlocked.
                    if triage_action not in _HUMAN_DECISION_LOCK_ACTIONS:
                        if declared_status == "approved" and not approval_basis:
                            approval_basis = "client_registry"
                            approval_ref = str(decl_entry.get("entry_id") or "") if decl_entry else ""
                            approved_baseline_dict = compute_workload_baseline(
                                w,
                                matched_decl=(outcome.matched_declaration if outcome is not None else matched_extra_decl),
                                mcp_manifest_sha256=(outcome.mcp_manifest_sha256 if outcome is not None else ""),
                                risk_tier=risk_tier,
                                approver="client_registry",
                                approval_basis="client_registry",
                                approved_at=now_iso,
                            )
                        elif not approval_basis:
                            for pol in active_policies:
                                if _policy_matches(
                                    pol,
                                    reconciliation_state=recon_state,
                                    match_tier=m_tier,
                                    has_owner=bool(owner),
                                    risk_tier=risk_tier,
                                    cloud=w_cloud,
                                    ref_now=ref_now,
                                ):
                                    approval_basis = "policy"
                                    approval_ref = str(pol.get("policy_id") or "")
                                    approver_val = f"policy:{approval_ref}"
                                    approved_baseline_dict = compute_workload_baseline(
                                        w,
                                        matched_decl=(outcome.matched_declaration if outcome is not None else matched_extra_decl),
                                        mcp_manifest_sha256=(outcome.mcp_manifest_sha256 if outcome is not None else ""),
                                        risk_tier=risk_tier,
                                        approver=approver_val,
                                        approval_basis="policy",
                                        approved_at=now_iso,
                                    )
                                    break

                    decision = evaluate_governance(
                        triage_action=triage_action,
                        owner=owner,
                        owner_source=owner_source,
                        registry_evidence=registry_evidence,
                        owner_tag_registers=tag_registers,
                        grace_started_at=grace_started_at,
                        sla_hours=sla_hours,
                        reference_now=ref_now,
                        iac_matched=iac_matched,
                        declared_status=declared_status,
                        reconciliation_state=recon_state,
                        approval_basis=approval_basis,
                        waiver_expires_at=existing_waiver_exp,
                        has_positive_shadow=pos_shadow,
                    )
                    val_status = decision.validation_status
                    retired_traffic = decision.governance_state == "RETIRED" and active_traffic

                    # Compute Axis 3 integrity / drift overlay
                    integrity_state = "IN_SYNC"
                    change_pending = False
                    change_reasons: list[str] = []
                    if decision.governance_state == "REJECTED":
                        integrity_state = "POLICY_VIOLATION_ACTIVE"
                    elif decision.governance_state == "RETIRED" and active_traffic:
                        integrity_state = "RESURRECTED"
                        change_pending = True
                        change_reasons = ["retired_workload_active_traffic"]
                    elif triage_action == "ACCEPT_SHADOW" and existing_waiver_exp:
                        exp_dt = _parse_utc(existing_waiver_exp)
                        if exp_dt is not None and ref_now >= exp_dt:
                            integrity_state = "WAIVER_EXPIRED"
                            change_pending = True
                            change_reasons = ["shadow_waiver_expired"]
                    elif decision.governance_state == "REGISTERED":
                        curr_baseline = compute_workload_baseline(
                            w,
                            matched_decl=(outcome.matched_declaration if outcome is not None else matched_extra_decl),
                            mcp_manifest_sha256=(outcome.mcp_manifest_sha256 if outcome is not None else ""),
                            risk_tier=risk_tier,
                        )
                        was_iac_matched = bool(existing["iac_matched"])
                        integrity_state, change_pending, change_reasons = diff_approval_baseline(
                            approved_baseline_dict if approved_baseline_dict else None,
                            curr_baseline,
                            iac_drift=iac_drift,
                            iac_was_matched=was_iac_matched,
                            iac_currently_matched=iac_matched,
                            coverage_complete=(cov_level == "COMPLETE"),
                        )
                    elif has_iac_drift:
                        integrity_state = "SUBSTANTIAL_MODIFICATION"
                        change_pending = True
                        change_reasons = [str(d.get("control") or "iac_drift") for d in iac_drift]

                    if pos_shadow and not expl_dict.get("has_positive_shadow"):
                        expl_dict = {**expl_dict, "has_positive_shadow": True}
                    expl_json = json.dumps(expl_dict, sort_keys=True)
                    approved_baseline_json = json.dumps(approved_baseline_dict, sort_keys=True)
                    change_reasons_json = json.dumps(change_reasons)

                    row_changed = (
                        str(existing["asset_id"]) != asset_id
                        or str(existing["name"]) != w.name
                        or str(existing["workload_kind"]) != w.workload_kind
                        or bool(existing["is_agent"]) != bool(w.is_agent)
                        or bool(existing["iac_matched"]) != iac_matched
                        or str(existing["iac_source"]) != iac_source
                        or existing_status != val_status
                        or existing_action != triage_action
                        or existing_owner != owner
                        or existing_team != team
                        or bool(existing["retired_with_active_traffic"]) != retired_traffic
                        or existing_grace_started_at != grace_started_at
                        or raw_osrc != owner_source
                        or existing_created_by_hint != created_by_hint
                        or existing_evidence_json != evidence_json
                        or existing_declared_status != declared_status
                        or existing_iac_drift_json != iac_drift_json
                        or existing_resource_type != str(w.resource_type or "")
                        or existing_recon_state != recon_state
                        or existing_integrity_state != integrity_state
                        or existing_match_tier != m_tier
                        or existing_match_conf != m_conf
                        or existing_cov_level != cov_level
                        or existing_expl_json != expl_json
                        or existing_approval_basis != approval_basis
                        or existing_approval_ref != approval_ref
                        or existing_approver != approver_val
                        or existing_baseline_json != approved_baseline_json
                        or existing_change_pending != change_pending
                        or existing_change_reasons_json != change_reasons_json
                    )
                    if row_changed:
                        updates.append(
                            (
                                asset_id,
                                w.name,
                                w.workload_kind,
                                int(w.is_agent),
                                int(iac_matched),
                                iac_source,
                                val_status,
                                triage_action,
                                owner,
                                team,
                                now_iso,
                                int(retired_traffic),
                                grace_started_at,
                                owner_source,
                                created_by_hint,
                                evidence_json,
                                declared_status,
                                iac_drift_json,
                                str(w.resource_type or ""),
                                recon_state,
                                integrity_state,
                                m_tier,
                                m_conf,
                                cov_level,
                                expl_json,
                                approval_basis,
                                approval_ref,
                                approver_val,
                                approved_baseline_json,
                                int(change_pending),
                                change_reasons_json,
                                existing_waiver_exp,
                                existing_ticket_ref,
                                target_pk,
                            )
                        )

                records.append(
                    RegistryRecord(
                        workload_id=public_wid,
                        asset_id=asset_id,
                        name=w.name,
                        workload_kind=w.workload_kind,
                        is_agent=bool(w.is_agent),
                        iac_matched=iac_matched,
                        iac_source=iac_source,
                        validation_status=decision.validation_status,
                        triage_action=triage_action,
                        owner=owner,
                        team=team,
                        first_seen_at=first_seen_at,
                        updated_at=now_iso if (existing is None or row_changed) else str(existing["updated_at"]),
                        hours_unassigned=decision.hours_unassigned,
                        sla_hours=sla_hours,
                        is_sla_overdue=decision.is_sla_overdue,
                        retired_with_active_traffic=retired_traffic,
                        notes=notes,
                        governance_state=decision.governance_state,
                        shadow_reason=decision.shadow_reason,
                        grace_reason=decision.grace_reason,
                        grace_started_at=decision.grace_started_at,
                        grace_ends_at=decision.grace_ends_at,
                        owner_source=owner_source,
                        created_by_hint=created_by_hint,
                        registry_evidence=registry_evidence,
                        has_iac_drift=has_iac_drift,
                        iac_drift=iac_drift,
                        resource_type=str(w.resource_type or ""),
                        reconciliation_state=recon_state,
                        integrity_drift_state=integrity_state,
                        match_tier=m_tier,
                        match_confidence=m_conf,
                        coverage_level=cov_level,
                        reconciliation_explanation=expl_dict,
                        approval_basis=approval_basis,
                        approval_ref=approval_ref,
                        approver=approver_val,
                        approved_baseline=approved_baseline_dict,
                        change_pending_flag=change_pending,
                        change_pending_reasons=change_reasons,
                        waiver_expires_at=(existing_waiver_exp if existing is not None else ""),
                        ticket_ref=(existing_ticket_ref if existing is not None else ""),
                    )
                )

            if key_migrations:
                for new_pk, old_pk in key_migrations:
                    conn.execute(
                        self._sql("UPDATE ai_registry SET workload_id = ? WHERE workload_id = ?"),
                        (new_pk, old_pk),
                    )
            if inserts:
                cols_sql = (
                    "INSERT INTO ai_registry ("
                    "workload_id, asset_id, name, workload_kind, is_agent, "
                    "iac_matched, iac_source, validation_status, triage_action, "
                    "owner, team, first_seen_at, updated_at, sla_hours, "
                    "retired_with_active_traffic, notes, actor, "
                    "grace_started_at, owner_source, created_by_hint, registry_evidence, "
                    "declared_status, iac_drift_json, resource_type, "
                    "reconciliation_state, integrity_drift_state, match_tier, match_confidence, "
                    "coverage_level, reconciliation_explanation_json, approval_basis, approval_ref, "
                    "approver, approved_baseline_json, change_pending_flag, change_pending_reasons_json, "
                    "waiver_expires_at, ticket_ref) VALUES "
                )
                row_placeholder = "(" + ", ".join("?" for _ in range(38)) + ")"
                upsert_sql = (
                    " ON CONFLICT(workload_id) DO UPDATE SET "
                    "asset_id = excluded.asset_id, name = excluded.name, "
                    "workload_kind = excluded.workload_kind, is_agent = excluded.is_agent, "
                    "iac_matched = excluded.iac_matched, iac_source = excluded.iac_source, "
                    "updated_at = excluded.updated_at, "
                    "created_by_hint = excluded.created_by_hint, "
                    "iac_drift_json = excluded.iac_drift_json, "
                    "resource_type = excluded.resource_type, "
                    "reconciliation_state = excluded.reconciliation_state, "
                    "integrity_drift_state = excluded.integrity_drift_state, "
                    "match_tier = excluded.match_tier, "
                    "match_confidence = excluded.match_confidence, "
                    "coverage_level = excluded.coverage_level, "
                    "reconciliation_explanation_json = excluded.reconciliation_explanation_json, "
                    "change_pending_flag = excluded.change_pending_flag, "
                    "change_pending_reasons_json = excluded.change_pending_reasons_json"
                )
                chunk_size = 50
                for start in range(0, len(inserts), chunk_size):
                    chunk = inserts[start : start + chunk_size]
                    placeholders = ", ".join(row_placeholder for _ in chunk)
                    flat_params = [val for tup in chunk for val in tup]
                    # Upsert: a concurrent scan may have inserted the same workload since our read.
                    conn.execute(self._sql(cols_sql + placeholders + upsert_sql), flat_params)
            if updates:
                conn.cursor().executemany(
                    self._sql(
                        """
                    UPDATE ai_registry
                    SET asset_id = ?, name = ?, workload_kind = ?, is_agent = ?,
                        iac_matched = ?, iac_source = ?, validation_status = ?,
                        triage_action = ?, owner = ?, team = ?,
                        updated_at = ?, retired_with_active_traffic = ?,
                        grace_started_at = ?, owner_source = ?, created_by_hint = ?,
                        registry_evidence = ?, declared_status = ?, iac_drift_json = ?,
                        resource_type = ?, reconciliation_state = ?, integrity_drift_state = ?,
                        match_tier = ?, match_confidence = ?, coverage_level = ?,
                        reconciliation_explanation_json = ?, approval_basis = ?, approval_ref = ?,
                        approver = ?, approved_baseline_json = ?, change_pending_flag = ?,
                        change_pending_reasons_json = ?, waiver_expires_at = ?, ticket_ref = ?
                    WHERE workload_id = ?
                    """
                    ),
                    updates,
                )
            if key_migrations or inserts or updates:
                conn.commit()

        for ev in audit_events:
            self.append_audit_event(
                actor=ev["actor"],
                asset_id=ev["asset_id"],
                event_type=ev["event_type"],
                from_state=ev["from_state"],
                to_state=ev["to_state"],
                detail=ev["detail"],
                reference_now=ref_now,
            )

        return records

    def upsert_scm_repo_snapshots(self, code_cicd_result: dict[str, Any] | None) -> int:
        """Persist per-repo SCM scan snapshots, keeping last-known-good snapshots for errored repos."""
        if not isinstance(code_cicd_result, dict) or not code_cicd_result:
            return 0
        status = str(code_cicd_result.get("status") or "").strip().lower()
        if status not in {"scanned", "partial", "ok"}:
            return 0
        repos = code_cicd_result.get("repositories")
        if not isinstance(repos, list):
            return 0
        scanned_at = str(code_cicd_result.get("scanned_at") or datetime.now(timezone.utc).isoformat())

        healthy_keys: set[str] = set()
        errored_keys: set[str] = set()
        upserts: list[tuple[Any, ...]] = []
        for repo in repos:
            if not isinstance(repo, dict):
                continue
            provider = str(repo.get("provider") or "").strip().lower()
            full_name = str(repo.get("full_name") or repo.get("name") or "").strip()
            if not full_name:
                continue
            org = str(repo.get("org") or (full_name.split("/", 1)[0] if "/" in full_name else "")).strip()
            snapshot_key = f"{provider}:{org}:{full_name}".lower()
            errors_val = repo.get("errors")
            has_error = bool(repo.get("error")) or (isinstance(errors_val, list) and len(errors_val) > 0)
            if has_error:
                errored_keys.add(snapshot_key)
                continue
            healthy_keys.add(snapshot_key)
            branch = str(repo.get("default_branch") or repo.get("branch") or "main").strip()
            commit_sha = str(repo.get("commit_sha") or "").strip()
            archived = 1 if bool(repo.get("archived")) else 0
            truncated = 1 if bool(repo.get("truncated")) else 0
            payload = {
                "provider": provider,
                "org": org,
                "full_name": full_name,
                "url": str(repo.get("url") or ""),
                "default_branch": branch,
                "commit_sha": commit_sha,
                "archived": bool(archived),
                "truncated": bool(truncated),
                "iac_declarations": list(repo.get("iac_declarations") or []),
                "compute_iac_declarations": list(repo.get("compute_iac_declarations") or []),
                "mcp_servers": list(repo.get("mcp_servers") or []),
                "ai_sdks": list(repo.get("ai_sdks") or []),
                "deploy_targets": list(repo.get("deploy_targets") or []),
                "pipelines": list(repo.get("pipelines") or []),
                "external_ai_refs": list(repo.get("external_ai_refs") or []),
                "is_protected_branch": bool(repo.get("is_protected_branch", True)),
            }
            upserts.append(
                (
                    snapshot_key,
                    provider,
                    org,
                    full_name,
                    branch,
                    commit_sha,
                    archived,
                    truncated,
                    "ok",
                    scanned_at,
                    json.dumps(payload, sort_keys=True),
                    0,
                )
            )

        with self._lock, self._connect() as conn:
            for tup in upserts:
                conn.execute(
                    self._sql(
                        """
                        INSERT INTO scm_repo_snapshots (
                            snapshot_key, provider, org, repo_full_name, branch,
                            commit_sha, archived, truncated, status, scanned_at,
                            payload_json, stale
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(snapshot_key) DO UPDATE SET
                            provider = excluded.provider,
                            org = excluded.org,
                            repo_full_name = excluded.repo_full_name,
                            branch = excluded.branch,
                            commit_sha = excluded.commit_sha,
                            archived = excluded.archived,
                            truncated = excluded.truncated,
                            status = excluded.status,
                            scanned_at = excluded.scanned_at,
                            payload_json = excluded.payload_json,
                            stale = 0
                        """
                    ),
                    tup,
                )
            for key in errored_keys:
                conn.execute(
                    self._sql("UPDATE scm_repo_snapshots SET stale = 1 WHERE snapshot_key = ?"),
                    (key,),
                )
            if status in {"scanned", "ok"} and not errored_keys and healthy_keys:
                # Full healthy scan: mark snapshots for removed repos so deleted IaC does not linger.
                rows = conn.execute(self._sql("SELECT snapshot_key FROM scm_repo_snapshots")).fetchall()
                for r in rows:
                    sk = str(r["snapshot_key"])
                    if sk not in healthy_keys:
                        conn.execute(
                            self._sql("UPDATE scm_repo_snapshots SET status = 'removed', stale = 1 WHERE snapshot_key = ?"),
                            (sk,),
                        )
            conn.commit()
        return len(upserts)

    def load_scm_repo_snapshots(self, *, include_removed: bool = False) -> list[dict[str, Any]]:
        """Load stored per-repo SCM snapshots (excluding removed repos by default)."""
        sql = (
            "SELECT * FROM scm_repo_snapshots ORDER BY snapshot_key ASC"
            if include_removed
            else "SELECT * FROM scm_repo_snapshots WHERE status != 'removed' ORDER BY snapshot_key ASC"
        )
        with self._lock, self._connect() as conn:
            rows = conn.execute(self._sql(sql)).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            raw_json = str(_row_get(r, "payload_json", "{}") or "{}")
            try:
                payload = json.loads(raw_json)
            except ValueError:
                payload = {}
            if not isinstance(payload, dict):
                payload = {}
            payload["snapshot_key"] = str(r["snapshot_key"])
            payload["provider"] = str(r["provider"])
            payload["org"] = str(r["org"])
            payload["full_name"] = str(r["repo_full_name"])
            payload["default_branch"] = str(r["branch"])
            payload["commit_sha"] = str(r["commit_sha"])
            payload["archived"] = bool(r["archived"])
            payload["truncated"] = bool(r["truncated"])
            payload["status"] = str(r["status"])
            payload["scanned_at"] = str(r["scanned_at"])
            payload["stale"] = bool(_row_get(r, "stale", 0))
            out.append(payload)
        return out

    def append_audit_event(
        self,
        *,
        actor: str,
        asset_id: str,
        event_type: str,
        from_state: str = "",
        to_state: str = "",
        detail: dict[str, Any] | None = None,
        reference_now: datetime | None = None,
    ) -> dict[str, Any]:
        """Append an immutable audit log entry to `ai_registry_audit`."""
        import uuid as _uuid

        at = _normalize_ref_now(reference_now).isoformat()
        event_id = _uuid.uuid4().hex
        detail_json = json.dumps(detail or {}, sort_keys=True)
        clean_actor = (actor or "system").strip()[:128]
        with self._lock, self._connect() as conn:
            row = conn.execute(self._sql("SELECT COALESCE(MAX(seq), 0) AS m FROM ai_registry_audit")).fetchone()
            seq = int(row["m"]) + 1
            conn.execute(
                self._sql(
                    """
                    INSERT INTO ai_registry_audit (
                        event_id, seq, at, actor, asset_id, event_type, from_state, to_state, detail_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """
                ),
                (event_id, seq, at, clean_actor, asset_id, event_type, from_state, to_state, detail_json),
            )
            conn.commit()
        return {
            "event_id": event_id,
            "seq": seq,
            "at": at,
            "actor": clean_actor,
            "asset_id": asset_id,
            "event_type": event_type,
            "from_state": from_state,
            "to_state": to_state,
            "detail": detail or {},
        }

    def list_audit_events(self, *, asset_id: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        """List append-only registry audit events newest-first."""
        cap = max(1, min(int(limit), 500))
        with self._lock, self._connect() as conn:
            if asset_id:
                rows = conn.execute(
                    self._sql("SELECT * FROM ai_registry_audit WHERE asset_id = ? ORDER BY seq DESC LIMIT ?"),
                    (asset_id, cap),
                ).fetchall()
            else:
                rows = conn.execute(
                    self._sql("SELECT * FROM ai_registry_audit ORDER BY seq DESC LIMIT ?"),
                    (cap,),
                ).fetchall()
        return [
            {
                "event_id": str(r["event_id"]),
                "seq": int(r["seq"]),
                "at": str(r["at"]),
                "actor": str(r["actor"]),
                "asset_id": str(r["asset_id"]),
                "event_type": str(r["event_type"]),
                "from_state": str(r["from_state"]),
                "to_state": str(r["to_state"]),
                "detail": _parse_json_dict(r["detail_json"]),
            }
            for r in rows
        ]

    def get_enforcement_mode(self) -> Literal["advisory", "enforced"]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                self._sql("SELECT value FROM registry_settings WHERE key = ?"),
                ("enforcement_mode",),
            ).fetchone()
        val = str(row["value"]).strip().lower() if row is not None else "advisory"
        return "enforced" if val == "enforced" else "advisory"

    def set_enforcement_mode(self, mode: str) -> Literal["advisory", "enforced"]:
        clean = str(mode or "").strip().lower()
        if clean not in {"advisory", "enforced"}:
            raise ValueError("enforcement_mode must be 'advisory' or 'enforced'")
        now_iso = datetime.now(timezone.utc).isoformat()
        with self._lock, self._connect() as conn:
            conn.execute(
                self._sql(
                    """
                    INSERT INTO registry_settings (key, value, updated_at) VALUES (?, ?, ?)
                    ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
                    """
                ),
                ("enforcement_mode", clean, now_iso),
            )
            conn.commit()
        return clean  # type: ignore[return-value]

    def list_stakeholders(self) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                self._sql("SELECT * FROM registry_stakeholders ORDER BY role ASC, email ASC")
            ).fetchall()
        return [
            {
                "stakeholder_id": str(r["stakeholder_id"]),
                "email": str(r["email"]),
                "display_name": str(r["display_name"]),
                "role": str(r["role"]),
                "scope_clouds": _parse_json_list(r["scope_clouds_json"]),
                "risk_tiers": _parse_json_list(r["risk_tiers_json"]),
                "backup_email": str(r["backup_email"]),
                "active": bool(r["active"]),
                "updated_at": str(r["updated_at"]),
            }
            for r in rows
        ]

    def replace_stakeholders(self, items: list[dict[str, Any]]) -> list[dict[str, Any]]:
        import uuid as _uuid

        now_iso = datetime.now(timezone.utc).isoformat()
        with self._lock, self._connect() as conn:
            conn.execute(self._sql("DELETE FROM registry_stakeholders"))
            for item in items:
                if not isinstance(item, dict):
                    continue
                email = str(item.get("email") or "").strip()
                if not email:
                    continue
                sid = str(item.get("stakeholder_id") or _uuid.uuid4().hex).strip()
                conn.execute(
                    self._sql(
                        """
                        INSERT INTO registry_stakeholders (
                            stakeholder_id, email, display_name, role,
                            scope_clouds_json, risk_tiers_json, backup_email, active, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """
                    ),
                    (
                        sid,
                        email,
                        str(item.get("display_name") or "").strip(),
                        str(item.get("role") or "approver").strip().lower(),
                        json.dumps(list(item.get("scope_clouds") or [])),
                        json.dumps(list(item.get("risk_tiers") or [])),
                        str(item.get("backup_email") or "").strip(),
                        1 if item.get("active", True) else 0,
                        now_iso,
                    ),
                )
            conn.commit()
        return self.list_stakeholders()

    @staticmethod
    def _rows_to_approval_policies(rows: list[Any]) -> list[dict[str, Any]]:
        return [
            {
                "policy_id": str(r["policy_id"]),
                "name": str(r["name"]),
                "conditions": _parse_json_dict(r["conditions_json"]),
                "max_risk_tier": str(r["max_risk_tier"]),
                "required_match_tier": int(r["required_match_tier"]),
                "owner_required": bool(r["owner_required"]),
                "approved_by": str(r["approved_by"]),
                "review_by": str(r["review_by"]),
                "enabled": bool(r["enabled"]),
                "created_at": str(r["created_at"]),
                "updated_at": str(r["updated_at"]),
            }
            for r in rows
        ]

    def list_approval_policies(self) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                self._sql("SELECT * FROM registry_approval_policies ORDER BY name ASC")
            ).fetchall()
        policies = self._rows_to_approval_policies(rows)
        self._approval_policies_cache = list(policies)
        return policies

    def replace_approval_policies(self, items: list[dict[str, Any]]) -> list[dict[str, Any]]:
        import uuid as _uuid

        now_iso = datetime.now(timezone.utc).isoformat()
        with self._lock, self._connect() as conn:
            conn.execute(self._sql("DELETE FROM registry_approval_policies"))
            for item in items:
                if not isinstance(item, dict):
                    continue
                name = str(item.get("name") or "").strip()
                if not name:
                    continue
                pid = str(item.get("policy_id") or _uuid.uuid4().hex).strip()
                conn.execute(
                    self._sql(
                        """
                        INSERT INTO registry_approval_policies (
                            policy_id, name, conditions_json, max_risk_tier,
                            required_match_tier, owner_required, approved_by,
                            review_by, enabled, created_at, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """
                    ),
                    (
                        pid,
                        name,
                        json.dumps(item.get("conditions") or {}, sort_keys=True),
                        str(item.get("max_risk_tier") or "medium").strip().lower(),
                        max(1, min(int(item.get("required_match_tier") or 1), 2)),
                        1 if item.get("owner_required", True) else 0,
                        str(item.get("approved_by") or "").strip(),
                        str(item.get("review_by") or "").strip(),
                        1 if item.get("enabled", True) else 0,
                        str(item.get("created_at") or now_iso),
                        now_iso,
                    ),
                )
            conn.commit()
        return self.list_approval_policies()

    def _check_sod_and_approver(self, actor: str, owner: str | None) -> bool:
        """Validate actor against SoD rules. Returns True when an advisory SoD warning applies."""
        mode = self.get_enforcement_mode()
        clean_actor = str(actor or "").strip()
        clean_owner = str(owner or "").strip()
        stakeholders = self.list_stakeholders()
        backup_hint = ""
        for st in stakeholders:
            if st.get("active") and st.get("backup_email"):
                backup_hint = str(st["backup_email"])
                break
        is_bot = is_bot_actor(clean_actor)
        is_self = bool(clean_owner and clean_actor.lower() == clean_owner.lower())
        if mode == "enforced":
            if is_bot:
                raise SoDViolationError(
                    f"Approver '{clean_actor}' appears to be a bot or service account; a human approver is required."
                )
            if is_self:
                suffix = f" Escalate to backup approver '{backup_hint}'." if backup_hint else ""
                raise SoDViolationError(
                    f"Separation of Duties violation: owner '{clean_owner}' cannot self-approve.{suffix}"
                )
        return is_bot or is_self

    def apply_triage(
        self,
        workload_id: str,
        req: RegistryTriageRequest,
        summary: PostureSummary,
        *,
        reference_now: datetime | None = None,
        root_dir: Path | None = None,
        extra_declarations: list[dict[str, Any]] | None = None,
    ) -> RegistryRecord:
        """Apply stakeholder triage decision with baseline pinning, waiver TTL, SoD, and audit logging."""
        from engineering_matcher import compute_workload_baseline

        ref_now = _normalize_ref_now(reference_now)
        workload, summary_ambiguous = _match_workload_in_summary(summary, workload_id)
        if summary_ambiguous:
            raise AmbiguousWorkloadError(
                f"Ambiguous workload_id '{workload_id}' matches multiple workloads; qualify with cloud or asset_id"
            )

        lookup_id = _extract_asset_id(workload, summary.subscription_id) if workload is not None else workload_id

        with self._lock, self._connect() as conn:
            existing_row, db_ambiguous, colliding = self._find_row_locked(conn, lookup_id)
        if db_ambiguous:
            raise AmbiguousWorkloadError(
                f"Ambiguous workload_id '{workload_id}' matches multiple workloads; qualify with cloud or asset_id"
            )
        if existing_row is None:
            if workload is None:
                raise KeyError(f"Workload '{workload_id}' not found")
            self.reconcile_posture(
                summary,
                reference_now=ref_now,
                root_dir=root_dir,
                extra_declarations=extra_declarations,
            )
            with self._lock, self._connect() as conn:
                existing_row, _db_amb, colliding = self._find_row_locked(conn, lookup_id)
            if existing_row is None:
                raise KeyError(f"Workload '{workload_id}' not found")

        db_pk = str(existing_row["workload_id"])
        asset_id = str(existing_row["asset_id"])
        _, bare = _parse_asset_id(asset_id, db_pk)
        summary_colliding = len(
            {_extract_asset_id(w, summary.subscription_id) for w in summary.workloads if w.id == bare}
        ) > 1
        public_wid = db_pk if (colliding or summary_colliding) else (bare or db_pk)
        existing = self._row_to_record(existing_row, ref_now, public_workload_id=public_wid)

        owner_in = req.owner.strip()
        team_in = req.team.strip()
        notes_in = req.notes.strip()
        ticket_in = req.ticket_ref.strip()
        actor = req.actor.strip() or "security-reviewer"

        if req.action == "ASSIGN_OWNER" and not owner_in:
            raise ValueError("owner is required when action is ASSIGN_OWNER")

        owner = owner_in or existing.owner
        if req.action in {"APPROVE", "REVALIDATE_DRIFT"} and not owner:
            raise ValueError(f"owner is required when action is {req.action}")

        if req.action == "ACCEPT_SHADOW":
            if not owner:
                raise ValueError("owner is required when action is ACCEPT_SHADOW")
            if not notes_in:
                raise ValueError("notes (justification) are required when action is ACCEPT_SHADOW")
            if not ticket_in:
                raise ValueError("ticket_ref is required when action is ACCEPT_SHADOW")

        sod_warning = False
        if req.action in {"APPROVE", "REVALIDATE_DRIFT", "ACCEPT_SHADOW"}:
            sod_warning = self._check_sod_and_approver(actor, owner)

        if req.action in {"APPROVE", "ASSIGN_OWNER", "ACCEPT_SHADOW", "REVALIDATE_DRIFT"} and owner:
            owner_source: OwnerSource = "triage"
        elif owner_in:
            owner_source = "triage"
        else:
            owner_source = existing.owner_source
        team = team_in or existing.team
        notes = notes_in if notes_in else existing.notes
        ticket_ref = ticket_in if ticket_in else existing.ticket_ref

        waiver_expires_at = existing.waiver_expires_at
        if req.action == "ACCEPT_SHADOW":
            waiver_days = max(1, min(int(req.waiver_days or DEFAULT_WAIVER_DAYS), 365))
            waiver_expires_at = (ref_now + timedelta(days=waiver_days)).isoformat()
        elif req.action in {"APPROVE", "REJECT", "REVOKE", "RETIRE"}:
            waiver_expires_at = ""

        base_evidence = [e for e in existing.registry_evidence if not e.startswith("triage:")]
        if req.action in {"APPROVE", "ASSIGN_OWNER", "ACCEPT_SHADOW", "REVALIDATE_DRIFT"}:
            registry_evidence = _dedupe_evidence([*base_evidence, f"triage:{req.action}"])
        else:
            registry_evidence = _dedupe_evidence(base_evidence)

        approval_basis = existing.approval_basis
        approval_ref = existing.approval_ref
        approver_val = existing.approver
        approved_baseline_dict = dict(existing.approved_baseline)
        integrity_state = existing.integrity_drift_state
        change_pending = existing.change_pending_flag
        change_reasons = list(existing.change_pending_reasons)

        now_iso = ref_now.isoformat()
        if req.action in {"APPROVE", "REVALIDATE_DRIFT"}:
            from engineering_matcher import _extract_runtime_mcp_sha256

            approval_basis = "human"
            approval_ref = ticket_ref or approval_ref
            approver_val = actor
            if workload is not None:
                approved_baseline_dict = compute_workload_baseline(
                    workload,
                    mcp_manifest_sha256=_extract_runtime_mcp_sha256(workload),
                    risk_tier=_risk_tier_for_workload(workload),
                    approver=actor,
                    approval_basis="human",
                    approved_at=now_iso,
                )
            integrity_state = "IN_SYNC"
            change_pending = False
            change_reasons = []
        elif req.action in {"REJECT", "REVOKE"}:
            approval_basis = ""
            integrity_state = "POLICY_VIOLATION_ACTIVE"
            change_pending = False
            change_reasons = []
        elif req.action == "ACCEPT_SHADOW":
            integrity_state = "IN_SYNC"
            change_pending = False
            change_reasons = []

        pos_shadow = bool(
            existing.reconciliation_explanation.get("has_positive_shadow")
            or existing.reconciliation_explanation.get("positive_shadow_reasons")
            or (workload is not None and bool(getattr(workload, "is_shadow_ai", False)))
        )
        decision = evaluate_governance(
            triage_action=req.action,
            owner=owner,
            owner_source=owner_source,
            registry_evidence=registry_evidence,
            owner_tag_registers=owner_tag_registers_enabled(),
            grace_started_at=existing.grace_started_at,
            sla_hours=existing.sla_hours,
            reference_now=ref_now,
            iac_matched=existing.iac_matched,
            declared_status=str(_row_get(existing_row, "declared_status", "") or ""),
            reconciliation_state=existing.reconciliation_state,
            approval_basis=approval_basis,
            waiver_expires_at=waiver_expires_at,
            has_positive_shadow=pos_shadow,
        )
        val_status = decision.validation_status

        active_traffic = _has_active_traffic(workload) if workload is not None else existing.retired_with_active_traffic
        retired_traffic = decision.governance_state == "RETIRED" and active_traffic
        if decision.governance_state == "RETIRED" and active_traffic:
            integrity_state = "RESURRECTED"

        with self._lock, self._connect() as conn:
            conn.execute(
                self._sql(
                    """
                UPDATE ai_registry
                SET validation_status = ?, triage_action = ?, owner = ?, team = ?,
                    updated_at = ?, retired_with_active_traffic = ?, notes = ?, actor = ?,
                    owner_source = ?, registry_evidence = ?, integrity_drift_state = ?,
                    approval_basis = ?, approval_ref = ?, approver = ?,
                    approved_baseline_json = ?, change_pending_flag = ?,
                    change_pending_reasons_json = ?, waiver_expires_at = ?, ticket_ref = ?
                WHERE workload_id = ?
                """
                ),
                (
                    val_status,
                    req.action,
                    owner,
                    team,
                    now_iso,
                    int(retired_traffic),
                    notes,
                    actor,
                    owner_source,
                    json.dumps(registry_evidence),
                    integrity_state,
                    approval_basis,
                    approval_ref,
                    approver_val,
                    json.dumps(approved_baseline_dict, sort_keys=True),
                    int(change_pending),
                    json.dumps(change_reasons),
                    waiver_expires_at,
                    ticket_ref,
                    db_pk,
                ),
            )
            conn.commit()
            row = conn.execute(
                self._sql("SELECT * FROM ai_registry WHERE workload_id = ?"),
                (db_pk,),
            ).fetchone()

        self.append_audit_event(
            actor=actor,
            asset_id=asset_id,
            event_type=f"triage:{req.action.lower()}",
            from_state=existing.governance_state,
            to_state=decision.governance_state,
            detail={
                "owner": owner or "",
                "ticket_ref": ticket_ref,
                "waiver_expires_at": waiver_expires_at,
                "sod_warning": sod_warning,
                "notes": notes[:240],
            },
            reference_now=ref_now,
        )

        assert row is not None
        return self._row_to_record(row, ref_now, public_workload_id=public_wid)

    def bulk_approve(
        self,
        asset_ids: list[str],
        summary: PostureSummary,
        *,
        actor: str,
        notes: str = "",
        reference_now: datetime | None = None,
    ) -> dict[str, Any]:
        """Bulk-approve eligible Tier-1 (>=0.90) low/medium-risk assets only."""
        ref_now = _normalize_ref_now(reference_now)
        approved: list[str] = []
        skipped: list[dict[str, str]] = []

        for raw_id in asset_ids:
            aid = str(raw_id or "").strip()
            if not aid:
                continue
            rec = self.get_record(aid)
            if rec is None:
                skipped.append({"asset_id": aid, "reason": "not_found"})
                continue
            workload, _ = _match_workload_in_summary(summary, aid)
            risk_tier = _risk_tier_for_workload(workload)
            if rec.match_tier != 1 or rec.match_confidence < 0.90:
                skipped.append({"asset_id": aid, "reason": "requires_tier_1_match_ge_0_90"})
                continue
            if risk_tier not in {"low", "medium"}:
                skipped.append({"asset_id": aid, "reason": f"risk_tier_{risk_tier}_requires_individual_review"})
                continue
            if not rec.owner:
                skipped.append({"asset_id": aid, "reason": "owner_required"})
                continue
            try:
                self.apply_triage(
                    aid,
                    RegistryTriageRequest(
                        action="APPROVE",
                        owner=rec.owner,
                        team=rec.team or "",
                        notes=notes or "Bulk approved Tier-1 engineered match",
                        actor=actor,
                    ),
                    summary,
                    reference_now=ref_now,
                )
                approved.append(aid)
            except (SoDViolationError, ValueError, AmbiguousWorkloadError) as exc:
                skipped.append({"asset_id": aid, "reason": str(exc)})

        return {"approved": approved, "skipped": skipped}
