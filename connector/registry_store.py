"""
Step-2 IaC Validation & 72-Hour SLA AI Registry Store (`connector/registry_store.py`).

Maintains a local SQLite registry of discovered AI workloads, validates them
against Bicep/JSON IaC declarations, tracks stakeholder triage actions
(`APPROVE`, `ASSIGN_OWNER`, `RETIRE`, `FLAG_SHADOW`), and flags unassigned
workloads breaching the 72-hour ownership SLA.
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel

import registry
from config import DEFAULT_DATA_DIR, ROOT_DIR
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
}

_FALLBACK_OWNER_TAG_KEYS = ("owner", "Owner", "contact", "createdBy", "maintainer")
_FALLBACK_TEAM_TAG_KEYS = ("team", "Team", "project", "costCenter", "workload")


class RegistryTriageRequest(BaseModel):
    action: Literal["APPROVE", "ASSIGN_OWNER", "RETIRE", "FLAG_SHADOW"]
    owner: str = ""
    team: str = ""
    notes: str = ""
    actor: str = "security-reviewer"


class RegistryRecord(BaseModel):
    workload_id: str
    asset_id: str
    name: str
    workload_kind: str
    is_agent: bool
    iac_matched: bool
    iac_source: str
    validation_status: Literal["APPROVED_AI", "SHADOW_AI", "RETIRED"]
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


def _parse_bicep_file(bicep_path: Path, root_dir: Path) -> dict[str, dict[str, str]]:
    declarations: dict[str, dict[str, str]] = {}
    try:
        rel_path = str(bicep_path.relative_to(root_dir))
    except ValueError:
        rel_path = str(bicep_path)

    lines = bicep_path.read_text(encoding="utf-8").splitlines()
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

        # Collect block until balanced braces close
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

        if template_name:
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
    declarations: dict[str, dict[str, str]] = {}
    try:
        rel_path = str(tf_path.relative_to(root_dir))
    except ValueError:
        rel_path = str(tf_path)

    lines = tf_path.read_text(encoding="utf-8").splitlines()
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
            canonical_rt = _TF_TYPE_ALIASES.get(tf_type.lower(), tf_type.lower())
            decl_entry = {
                "symbol": symbol,
                "resource_type": canonical_rt,
                "tf_type": tf_type.lower(),
                "template_name": template_name,
                "name_pattern": _build_bicep_name_pattern(template_name),
                "source": f"{rel_path}:{start_line}",
                "bicep_file": rel_path,
            }
            declarations[template_name] = decl_entry
            disp = attrs_found.get("display_name")
            if disp and disp != template_name and disp not in declarations:
                declarations[disp] = decl_entry

        i = max(j, i + 1)

    return declarations


_IAC_DECL_CACHE: dict[tuple[Any, ...], dict[str, dict[str, str]]] = {}


def _extract_sub_from_rid(resource_id: str, fallback: str) -> str:
    m = re.search(r"/subscriptions/([^/]+)", str(resource_id or ""), re.IGNORECASE)
    return m.group(1) if m else fallback


def _is_gcp_workload(w: DiscoveredWorkload) -> bool:
    raw = w.raw_evidence or {}
    if "gcp_resource" in raw:
        return True
    rt = str(w.resource_type or "").lower()
    if "googleapis.com/" in rt:
        return True
    rid = str(w.resource_id or "")
    return rid.startswith("projects/") and "/subscriptions/" not in rid.lower()


def _extract_asset_id(w: DiscoveredWorkload, fallback_tenant: str) -> str:
    if _is_gcp_workload(w):
        m = re.search(r"projects/([^/]+)", str(w.resource_id or ""))
        pid = m.group(1) if m else fallback_tenant
        return f"gcp:{pid}:{w.id}"
    sub_id = _extract_sub_from_rid(w.resource_id, fallback_tenant)
    return f"azure:{sub_id}:{w.id}"


def discover_iac_declarations(root_dir: Path = ROOT_DIR) -> dict[str, dict[str, str]]:
    """Parse `AISPM_IAC_MANIFEST` JSON or `infra/*.bicep` for declared AI/compute resources (cached by mtime)."""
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

    infra_dir = Path(root_dir) / "infra"
    if not infra_dir.is_dir():
        return {}

    bicep_files = sorted(infra_dir.glob("*.bicep"))
    tf_files = sorted(infra_dir.rglob("*.tf"))
    iac_sig = tuple((str(p), p.stat().st_mtime_ns) for p in [*bicep_files, *tf_files])
    cache_key = ("iac", str(Path(root_dir).resolve()), iac_sig)
    if cache_key in _IAC_DECL_CACHE:
        return _IAC_DECL_CACHE[cache_key]

    declarations: dict[str, dict[str, str]] = {}
    for bicep_file in bicep_files:
        declarations.update(_parse_bicep_file(bicep_file, Path(root_dir)))
    for tf_file in tf_files:
        declarations.update(_parse_tf_file(tf_file, Path(root_dir)))
    _IAC_DECL_CACHE[cache_key] = declarations
    return declarations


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

    for decl in declarations.values():
        pattern = decl.get("name_pattern") or ""
        if pattern and re.match(pattern, workload_name):
            return decl
    return None


def _extract_tags_ownership(w: DiscoveredWorkload) -> tuple[str | None, str | None]:
    raw = w.raw_evidence or {}
    arm_meta = (
        raw.get("gcp_resource")
        or raw.get("arm_account")
        or raw.get("arm_compute")
        or raw.get("arm_ml_workspace")
        or raw.get("arm_ml_endpoint")
        or {}
    )
    tags = arm_meta.get("labels") or arm_meta.get("tags") or {}
    if not isinstance(tags, dict):
        tags = {}

    owner_keys = getattr(registry, "OWNER_TAG_KEYS", _FALLBACK_OWNER_TAG_KEYS)
    team_keys = getattr(registry, "TEAM_TAG_KEYS", _FALLBACK_TEAM_TAG_KEYS)

    owner: str | None = None
    for k in owner_keys:
        val = tags.get(k) or tags.get(str(k).lower())
        if isinstance(val, str) and val.strip():
            owner = val.strip()
            break
    if not owner:
        created_by = arm_meta.get("created_by")
        if isinstance(created_by, str) and created_by.strip() and "@" in created_by:
            owner = created_by.strip()

    team: str | None = None
    for k in team_keys:
        if str(k).lower() == "workload":
            continue
        val = tags.get(k) or tags.get(str(k).lower())
        if isinstance(val, str) and val.strip():
            team = val.strip()
            break
    return owner, team


def _has_active_traffic(w: DiscoveredWorkload) -> bool:
    return bool(w.call_count_24h > 0 or w.traces or w.network_flows)


def _default_validation(w: DiscoveredWorkload, iac_matched: bool) -> tuple[Literal["APPROVED_AI", "SHADOW_AI"], str]:
    if iac_matched and (not w.is_shadow_ai) and w.app_insights_enabled:
        return "APPROVED_AI", "AUTO_IAC_VALIDATED"
    return "SHADOW_AI", "PENDING_TRIAGE"


class AIRegistryStore:
    """SQLite-backed Step-2 IaC validation and 72-hour SLA AI registry store."""

    def __init__(self, db_path: Path | None = None, sla_hours: int = DEFAULT_SLA_HOURS) -> None:
        self.db_path = Path(db_path) if db_path is not None else DEFAULT_REGISTRY_DB_FILE
        self.sla_hours = max(1, int(sla_hours))
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=10.0)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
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
                    actor TEXT NOT NULL DEFAULT 'system'
                )
                """
            )
            conn.commit()

    @staticmethod
    def _compute_sla(
        first_seen_at: str,
        owner: str | None,
        sla_hours: int,
        ref_now: datetime,
    ) -> tuple[float, bool]:
        if owner:
            return 0.0, False
        first_dt = _parse_utc(first_seen_at) or ref_now
        hours_unassigned = round(max(0.0, (ref_now - first_dt).total_seconds() / 3600.0), 2)
        return hours_unassigned, hours_unassigned >= sla_hours

    def _row_to_record(self, row: sqlite3.Row, ref_now: datetime) -> RegistryRecord:
        owner = str(row["owner"]) if row["owner"] else None
        team = str(row["team"]) if row["team"] else None
        sla_hours = int(row["sla_hours"])
        first_seen_at = str(row["first_seen_at"])
        hours_unassigned, is_sla_overdue = self._compute_sla(first_seen_at, owner, sla_hours, ref_now)
        return RegistryRecord(
            workload_id=str(row["workload_id"]),
            asset_id=str(row["asset_id"]),
            name=str(row["name"]),
            workload_kind=str(row["workload_kind"]),
            is_agent=bool(row["is_agent"]),
            iac_matched=bool(row["iac_matched"]),
            iac_source=str(row["iac_source"]),
            validation_status=str(row["validation_status"]),  # type: ignore[arg-type]
            triage_action=str(row["triage_action"]),
            owner=owner,
            team=team,
            first_seen_at=first_seen_at,
            updated_at=str(row["updated_at"]),
            hours_unassigned=hours_unassigned,
            sla_hours=sla_hours,
            is_sla_overdue=is_sla_overdue,
            retired_with_active_traffic=bool(row["retired_with_active_traffic"]),
            notes=str(row["notes"] or ""),
        )

    def get_record(
        self,
        workload_id: str,
        *,
        reference_now: datetime | None = None,
    ) -> RegistryRecord | None:
        """Fetch a single registry record by `workload_id`."""
        ref_now = _normalize_ref_now(reference_now)
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM ai_registry WHERE workload_id = ?",
                (workload_id,),
            ).fetchone()
        if row is None:
            return None
        return self._row_to_record(row, ref_now)

    def reconcile_posture(
        self,
        summary: PostureSummary,
        *,
        reference_now: datetime | None = None,
        root_dir: Path = ROOT_DIR,
    ) -> list[RegistryRecord]:
        """Reconcile current discovered workloads against IaC declarations and persisted triage state."""
        ref_now = _normalize_ref_now(reference_now)
        scanned_dt = _parse_utc(summary.scanned_at)
        seed_dt = scanned_dt if (scanned_dt is not None and scanned_dt <= ref_now) else ref_now
        seed_iso = seed_dt.isoformat()
        now_iso = ref_now.isoformat()

        declarations = discover_iac_declarations(root_dir=root_dir)
        records: list[RegistryRecord] = []
        inserts: list[tuple[Any, ...]] = []
        updates: list[tuple[Any, ...]] = []

        with self._connect() as conn:
            existing_rows = conn.execute("SELECT * FROM ai_registry").fetchall()
            existing_by_id = {str(r["workload_id"]): r for r in existing_rows}

            for w in summary.workloads:
                asset_id = _extract_asset_id(w, summary.subscription_id)
                decl = match_iac_declaration(w.name, w.resource_type, declarations)
                iac_matched = decl is not None
                iac_source = decl["source"] if decl is not None else ""
                active_traffic = _has_active_traffic(w)

                existing = existing_by_id.get(w.id)
                if existing is None:
                    val_status, triage_action = _default_validation(w, iac_matched)
                    tag_owner, tag_team = _extract_tags_ownership(w)
                    retired_traffic = val_status == "RETIRED" and active_traffic
                    first_seen_at = seed_iso
                    sla_hours = self.sla_hours
                    owner = tag_owner
                    team = tag_team
                    notes = ""
                    inserts.append(
                        (
                            w.id,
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
                        )
                    )
                else:
                    existing_action = str(existing["triage_action"])
                    existing_status = str(existing["validation_status"])
                    existing_owner = str(existing["owner"]) if existing["owner"] else None
                    existing_team = str(existing["team"]) if existing["team"] else None
                    first_seen_at = str(existing["first_seen_at"])
                    sla_hours = int(existing["sla_hours"])
                    notes = str(existing["notes"] or "")

                    if existing_action in {"APPROVE", "RETIRE", "FLAG_SHADOW", "ASSIGN_OWNER"}:
                        val_status = existing_status
                        triage_action = existing_action
                    else:
                        val_status, triage_action = _default_validation(w, iac_matched)

                    if not existing_owner or not existing_team:
                        tag_owner, tag_team = _extract_tags_ownership(w)
                        existing_owner = existing_owner or tag_owner
                        existing_team = existing_team or tag_team

                    owner = existing_owner
                    team = existing_team
                    retired_traffic = val_status == "RETIRED" and active_traffic
                    row_changed = (
                        str(existing["asset_id"]) != asset_id
                        or str(existing["name"]) != w.name
                        or str(existing["workload_kind"]) != w.workload_kind
                        or bool(existing["is_agent"]) != bool(w.is_agent)
                        or bool(existing["iac_matched"]) != iac_matched
                        or str(existing["iac_source"]) != iac_source
                        or existing_status != val_status
                        or existing_action != triage_action
                        or (str(existing["owner"]) if existing["owner"] else None) != owner
                        or (str(existing["team"]) if existing["team"] else None) != team
                        or bool(existing["retired_with_active_traffic"]) != retired_traffic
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
                                w.id,
                            )
                        )

                hours_unassigned, is_sla_overdue = self._compute_sla(first_seen_at, owner, sla_hours, ref_now)
                records.append(
                    RegistryRecord(
                        workload_id=w.id,
                        asset_id=asset_id,
                        name=w.name,
                        workload_kind=w.workload_kind,
                        is_agent=bool(w.is_agent),
                        iac_matched=iac_matched,
                        iac_source=iac_source,
                        validation_status=val_status,  # type: ignore[arg-type]
                        triage_action=triage_action,
                        owner=owner,
                        team=team,
                        first_seen_at=first_seen_at,
                        updated_at=now_iso if (existing is None or row_changed) else str(existing["updated_at"]),
                        hours_unassigned=hours_unassigned,
                        sla_hours=sla_hours,
                        is_sla_overdue=is_sla_overdue,
                        retired_with_active_traffic=retired_traffic,
                        notes=notes,
                    )
                )

            if inserts:
                cols_sql = (
                    "INSERT INTO ai_registry ("
                    "workload_id, asset_id, name, workload_kind, is_agent, "
                    "iac_matched, iac_source, validation_status, triage_action, "
                    "owner, team, first_seen_at, updated_at, sla_hours, "
                    "retired_with_active_traffic, notes, actor) VALUES "
                )
                row_placeholder = "(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
                chunk_size = 50
                for start in range(0, len(inserts), chunk_size):
                    chunk = inserts[start : start + chunk_size]
                    placeholders = ", ".join(row_placeholder for _ in chunk)
                    flat_params = [val for tup in chunk for val in tup]
                    conn.execute(cols_sql + placeholders, flat_params)
            if updates:
                conn.executemany(
                    """
                    UPDATE ai_registry
                    SET asset_id = ?, name = ?, workload_kind = ?, is_agent = ?,
                        iac_matched = ?, iac_source = ?, validation_status = ?,
                        triage_action = ?, owner = ?, team = ?,
                        updated_at = ?, retired_with_active_traffic = ?
                    WHERE workload_id = ?
                    """,
                    updates,
                )
            if inserts or updates:
                conn.commit()

        return records

    def apply_triage(
        self,
        workload_id: str,
        req: RegistryTriageRequest,
        summary: PostureSummary,
        *,
        reference_now: datetime | None = None,
        root_dir: Path = ROOT_DIR,
    ) -> RegistryRecord:
        """Apply stakeholder triage decision (`APPROVE`, `ASSIGN_OWNER`, `RETIRE`, `FLAG_SHADOW`)."""
        ref_now = _normalize_ref_now(reference_now)
        workload = next((w for w in summary.workloads if w.id == workload_id), None)

        existing = self.get_record(workload_id, reference_now=ref_now)
        if existing is None:
            if workload is None:
                raise KeyError(f"Workload '{workload_id}' not found")
            self.reconcile_posture(summary, reference_now=ref_now, root_dir=root_dir)
            existing = self.get_record(workload_id, reference_now=ref_now)
            if existing is None:
                raise KeyError(f"Workload '{workload_id}' not found")

        owner_in = req.owner.strip()
        team_in = req.team.strip()
        notes_in = req.notes.strip()

        if req.action == "ASSIGN_OWNER" and not owner_in:
            raise ValueError("owner is required when action is ASSIGN_OWNER")

        owner = owner_in or existing.owner
        team = team_in or existing.team
        notes = notes_in if notes_in else existing.notes

        if req.action == "APPROVE":
            val_status: Literal["APPROVED_AI", "SHADOW_AI", "RETIRED"] = "APPROVED_AI"
        elif req.action == "RETIRE":
            val_status = "RETIRED"
        elif req.action == "FLAG_SHADOW":
            val_status = "SHADOW_AI"
        else:  # ASSIGN_OWNER
            val_status = existing.validation_status

        active_traffic = _has_active_traffic(workload) if workload is not None else existing.retired_with_active_traffic
        retired_traffic = val_status == "RETIRED" and active_traffic
        now_iso = ref_now.isoformat()

        with self._connect() as conn:
            conn.execute(
                """
                UPDATE ai_registry
                SET validation_status = ?, triage_action = ?, owner = ?, team = ?,
                    updated_at = ?, retired_with_active_traffic = ?, notes = ?, actor = ?
                WHERE workload_id = ?
                """,
                (
                    val_status,
                    req.action,
                    owner,
                    team,
                    now_iso,
                    int(retired_traffic),
                    notes,
                    req.actor.strip() or "security-reviewer",
                    workload_id,
                ),
            )
            conn.commit()
            row = conn.execute(
                "SELECT * FROM ai_registry WHERE workload_id = ?",
                (workload_id,),
            ).fetchone()

        assert row is not None
        return self._row_to_record(row, ref_now)
