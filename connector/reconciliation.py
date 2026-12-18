"""Pure reconciliation engine matching declared AI register entries to discovered cloud workloads.

Implements deterministic 4-tier matching (exact/confirmed -> scoped name -> unscoped unique
name -> fuzzy candidate), attribute drift detection, scan-scope coverage evaluation, and
distinct-scan absence tracking. Contains no database, FastAPI, or wall-clock dependencies.
"""

from __future__ import annotations

import difflib
import re
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from models import PostureSummary

RECONCILIATION_STATUSES: tuple[str, ...] = (
    "MATCHED",
    "MATCHED_WITH_DRIFT",
    "OURS_ONLY",
    "THEIRS_ONLY",
    "POSSIBLY_RETIRED",
    "COVERAGE_GAP",
    "DECLARED_EXTERNAL",
    "PLANNED",
    "MATCH_CANDIDATE",
    "DUPLICATE_CONFLICT",
)

ENV_TOKENS: frozenset[str] = frozenset(
    {"prod", "prd", "production", "staging", "stg", "dev", "test", "qa", "uat"}
)

FUZZY_SIMILARITY_THRESHOLD = 0.85
MAX_FUZZY_CANDIDATES = 5
RETIREMENT_MIN_MISSED_SCANS = 2
RETIREMENT_MIN_DAYS = 7

_CHAR_INDEX: dict[str, int] = {
    ch: idx for idx, ch in enumerate("abcdefghijklmnopqrstuvwxyz0123456789")
}
_CHAR_BIT: dict[str, int] = {
    ch: 1 << idx for idx, ch in enumerate("abcdefghijklmnopqrstuvwxyz0123456789")
}


def _fuzzy_signature(text: str) -> tuple[int, tuple[int, ...], tuple[tuple[int, int], ...]]:
    """Return (bitmask, 36-slot counts tuple, non-zero (index, count) pairs) for [a-z0-9] text."""
    counts = [0] * 36
    mask = 0
    for ch in text:
        idx = _CHAR_INDEX.get(ch)
        if idx is not None:
            counts[idx] += 1
            mask |= 1 << idx
    counts_tuple = tuple(counts)
    items = tuple((i, c) for i, c in enumerate(counts) if c)
    return mask, counts_tuple, items

_NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")
_AZURE_SUB_RE = re.compile(r"/subscriptions/([^/]+)", re.IGNORECASE)
_GCP_PROJECT_PATH_RE = re.compile(r"^(projects/)([^/]+)(/.*)$", re.IGNORECASE)

_RESOURCE_TYPE_ALIASES: dict[str, str] = {
    # AWS
    "aws_bedrockagent_agent": "aws::bedrock::agent",
    "aws_bedrockagent_knowledge_base": "aws::bedrock::knowledgebase",
    "aws_bedrock_guardrail": "aws::bedrock::guardrail",
    "aws_bedrock_custom_model": "aws::bedrock::custommodel",
    "aws_bedrock_provisioned_model_throughput": "aws::bedrock::provisionedmodelthroughput",
    "aws_bedrock_inference_profile": "aws::bedrock::applicationinferenceprofile",
    "aws::bedrock::inferenceprofile": "aws::bedrock::applicationinferenceprofile",
    "aws_bedrockagent_flow": "aws::bedrock::flow",
    "aws_bedrock_flow": "aws::bedrock::flow",
    "aws_bedrockagent_prompt": "aws::bedrock::prompt",
    "aws_bedrockagentcore_agent_runtime": "aws::bedrockagentcore::runtime",
    "aws_bedrockagentcore_gateway": "aws::bedrockagentcore::gateway",
    "aws_bedrockagentcore_memory": "aws::bedrockagentcore::memory",
    "aws_bedrockagentcore_policy_engine": "aws::bedrockagentcore::policyengine",
    "aws_sagemaker_endpoint": "aws::sagemaker::endpoint",
    "aws_sagemaker_model": "aws::sagemaker::model",
    "aws_sagemaker_notebook_instance": "aws::sagemaker::notebookinstance",
    "aws_sagemaker_domain": "aws::sagemaker::domain",
    "aws_sagemaker_pipeline": "aws::sagemaker::pipeline",
    "aws_sagemaker_model_package_group": "aws::sagemaker::modelpackagegroup",
    "aws_kendra_index": "aws::kendra::index",
    "aws_lexv2models_bot": "aws::lex::bot",
    "aws_qbusiness_application": "aws::qbusiness::application",
    # Azure
    "azurerm_cognitive_account": "microsoft.cognitiveservices/accounts",
    "azurerm_ai_services": "microsoft.cognitiveservices/accounts",
    "azurerm_cognitive_deployment": "microsoft.cognitiveservices/accounts/deployments",
    "azurerm_cognitive_account_project": "microsoft.cognitiveservices/accounts/projects",
    "azurerm_ai_foundry": "microsoft.machinelearningservices/workspaces",
    "azurerm_ai_foundry_project": "microsoft.machinelearningservices/workspaces",
    "azurerm_machine_learning_workspace": "microsoft.machinelearningservices/workspaces",
    "azurerm_search_service": "microsoft.search/searchservices",
    "azurerm_bot_service_azure_bot": "microsoft.botservice/botservices",
    "azurerm_bot_channels_registration": "microsoft.botservice/botservices",
    "azurerm_container_app": "microsoft.app/containerapps",
    "azurerm_linux_function_app": "microsoft.web/sites",
    "azurerm_windows_function_app": "microsoft.web/sites",
    "azurerm_function_app": "microsoft.web/sites",
    "azurerm_linux_web_app": "microsoft.web/sites",
    "azurerm_windows_web_app": "microsoft.web/sites",
    # GCP
    "aiplatform.googleapis.com/endpoint": "google_vertex_ai_endpoint",
    "aiplatform.googleapis.com/reasoningengine": "google_vertex_ai_reasoning_engine",
    "aiplatform.googleapis.com/index": "google_vertex_ai_index",
    "aiplatform.googleapis.com/indexendpoint": "google_vertex_ai_index_endpoint",
    "aiplatform.googleapis.com/dataset": "google_vertex_ai_dataset",
    "aiplatform.googleapis.com/featurestore": "google_vertex_ai_featurestore",
    "aiplatform.googleapis.com/featureonlinestore": "google_vertex_ai_feature_online_store",
    "discoveryengine.googleapis.com/datastore": "google_discovery_engine_data_store",
    "modelarmor.googleapis.com/template": "google_model_armor_template",
    "dialogflow.googleapis.com/agent": "google_dialogflow_cx_agent",
    "documentai.googleapis.com/processor": "google_document_ai_processor",
    "notebooks.googleapis.com/instance": "google_workbench_instance",
    "google_notebooks_instance": "google_workbench_instance",
    "run.googleapis.com/service": "google_cloud_run_v2_service",
    "google_cloud_run_service": "google_cloud_run_v2_service",
}


def _to_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _parse_utc(ts: str | None) -> datetime | None:
    if not ts:
        return None
    raw = str(ts).strip()
    if not raw:
        return None
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(raw)
    except ValueError:
        return None
    return _to_utc(parsed)


def _norm_ts(ts: str | None) -> str:
    raw = str(ts or "").strip()
    if not raw:
        return ""
    parsed = _parse_utc(raw)
    return parsed.isoformat() if parsed is not None else raw


def normalize_name(name: str) -> str:
    """Normalize a workload or entry display name for Tier 2/3 matching.

    Lowercases and collapses punctuation/separators into single spaces while preserving
    environment tokens (such as ``prod`` and ``dev``) so distinct environments never auto-merge.
    """
    return _NON_ALNUM_RE.sub(" ", str(name or "").strip().lower()).strip()


def _fuzzy_base_name(name: str) -> str:
    tokens = re.findall(r"[a-z0-9]+", str(name or "").lower())
    if not tokens:
        return ""
    filtered = [t for t in tokens if t not in ENV_TOKENS]
    chosen = filtered if filtered else tokens
    return "".join(chosen)


def fuzzy_name_similarity(name_a: str, name_b: str) -> float:
    """Return Tier-4 similarity ratio after removing environment tokens and separators."""
    base_a = _fuzzy_base_name(name_a)
    base_b = _fuzzy_base_name(name_b)
    if not base_a or not base_b:
        return 0.0
    return difflib.SequenceMatcher(None, base_a, base_b).ratio()


def _norm_resource_id(resource_id: str | None) -> str:
    return str(resource_id or "").strip().rstrip("/").lower()


_KNOWN_CANONICAL_RESOURCE_TYPES: frozenset[str] = frozenset(_RESOURCE_TYPE_ALIASES.values())
_CANONICAL_CLOUD_TYPE_RE = re.compile(
    r"^(?:aws::[a-z0-9]+::[a-z0-9]+|microsoft\.[a-z0-9]+/[a-z0-9/]+|"
    r"[a-z0-9]+\.googleapis\.com/[a-z0-9/]+|(?:aws|azurerm|google)_[a-z0-9_]+)$"
)


def _known_canonical_resource_type(resource_type: str | None) -> str | None:
    low = str(resource_type or "").strip().lower()
    if not low:
        return None
    if low in _RESOURCE_TYPE_ALIASES:
        return _RESOURCE_TYPE_ALIASES[low]
    if low in _KNOWN_CANONICAL_RESOURCE_TYPES:
        return low
    if _CANONICAL_CLOUD_TYPE_RE.match(low):
        return low
    return None


def resource_types_compatible(rt_a: str | None, rt_b: str | None) -> bool:
    """Return False only when BOTH resolve to known canonical cloud types and differ."""
    ca = _known_canonical_resource_type(rt_a)
    cb = _known_canonical_resource_type(rt_b)
    if ca is None or cb is None:
        return True
    return ca == cb


def _extract_gcp_project_map_from_scope(scope: dict[str, Any] | None) -> dict[str, str]:
    """Return a map of lowercase project_number -> lowercase project_id (and id -> id)."""
    num_to_id: dict[str, str] = {}
    gcp = (scope or {}).get("gcp")
    if not isinstance(gcp, dict):
        return num_to_id

    for dict_key in ("project_numbers", "project_map"):
        raw_map = gcp.get(dict_key)
        if isinstance(raw_map, dict):
            for k, v in raw_map.items():
                ks = str(k or "").strip().lower()
                vs = str(v or "").strip().lower()
                if not ks or not vs:
                    continue
                if vs.isdigit() and not ks.isdigit():
                    num_to_id[vs] = ks
                elif ks.isdigit() and not vs.isdigit():
                    num_to_id[ks] = vs

    raw_projects = gcp.get("projects")
    if isinstance(raw_projects, list):
        for item in raw_projects:
            if not isinstance(item, dict):
                continue
            pid = str(item.get("project_id") or item.get("id") or "").strip().lower()
            pnum = str(item.get("project_number") or item.get("number") or "").strip().lower()
            if pid and pnum and pnum.isdigit():
                num_to_id[pnum] = pid

    return num_to_id


def _build_gcp_project_number_map(
    scope: dict[str, Any] | None,
    records: list[dict[str, Any]],
) -> dict[str, str]:
    """Combine scope-level and record-level GCP project_number -> project_id mappings."""
    num_to_id = _extract_gcp_project_map_from_scope(scope)
    for rec in records:
        if str(rec.get("cloud") or "").strip().lower() != "gcp":
            continue
        acct = str(rec.get("account_ref") or "").strip().lower()
        rid = _norm_resource_id(rec.get("resource_id"))
        m = _GCP_PROJECT_PATH_RE.match(rid)
        if m and acct and not acct.isdigit() and m.group(2).isdigit():
            num_to_id.setdefault(m.group(2), acct)
    return num_to_id


def _canonicalize_gcp_resource_id(rid: str, gcp_num_to_id: dict[str, str]) -> str:
    m = _GCP_PROJECT_PATH_RE.match(rid)
    if not m:
        return rid
    seg = m.group(2).lower()
    mapped = gcp_num_to_id.get(seg, seg)
    return f"projects/{mapped}{m.group(3)}"


def _normalize_aws_account_id(account_ref: str | None) -> str:
    low = str(account_ref or "").strip().lower()
    if low.isdigit() and len(low) <= 12:
        return low.zfill(12)
    return low


def _canonicalize_account_ref(
    cloud: str,
    account_ref: str | None,
    gcp_num_to_id: dict[str, str] | None = None,
) -> str:
    low = str(account_ref or "").strip().lower()
    if not low:
        return ""
    if cloud == "aws":
        return _normalize_aws_account_id(low)
    if cloud == "gcp" and gcp_num_to_id:
        return gcp_num_to_id.get(low, low)
    return low


def _infer_error_cloud(err: Any, default_cloud: str) -> str:
    if isinstance(err, dict):
        explicit = str(err.get("cloud") or "").strip().lower()
        if explicit in {"azure", "aws", "gcp"}:
            return explicit
        collector = str(err.get("collector") or "").strip().lower()
        if collector.startswith("aws"):
            return "aws"
        if collector.startswith("gcp"):
            return "gcp"
        if collector.startswith(("azure", "arm", "foundry", "purview", "power_platform", "copilot")):
            return "azure"
    return default_cloud


def build_scan_scope(summary: PostureSummary | Any) -> dict[str, Any]:
    """Derive the contract scan-scope dictionary purely from a ``PostureSummary``."""
    if summary is None:
        return {
            "clouds": [],
            "azure": {"subscription_ids": []},
            "aws": {"account_ids": [], "regions": []},
            "gcp": {"project_ids": []},
            "errored_clouds": [],
            "scanned_at": "",
        }

    scanned_at = str(getattr(summary, "scanned_at", "") or "").strip()
    raw_clouds = getattr(summary, "clouds_scanned", None)
    clouds_scanned = {
        str(c).strip().lower()
        for c in (raw_clouds if isinstance(raw_clouds, (list, tuple, set)) else [])
        if str(c or "").strip()
    }

    clouds: set[str] = set()
    errored_clouds: set[str] = set()

    # Azure scope
    azure_subs: set[str] = set()
    sub_id = str(getattr(summary, "subscription_id", "") or "").strip()
    identity = getattr(summary, "identity", None)
    if not sub_id and identity is not None:
        id_cloud = str(getattr(identity, "cloud", "azure") or "azure").strip().lower()
        if id_cloud == "azure":
            sub_id = str(getattr(identity, "subscription_id", "") or "").strip()

    azure_scanned = ("azure" in clouds_scanned) or (not clouds_scanned and bool(sub_id))
    if azure_scanned:
        clouds.add("azure")
        if sub_id:
            azure_subs.add(sub_id)
        for w in getattr(summary, "workloads", None) or []:
            w_cloud = str(getattr(w, "cloud", "") or "").strip().lower()
            if w_cloud == "azure":
                m = _AZURE_SUB_RE.search(str(getattr(w, "resource_id", "") or ""))
                if m and m.group(1).strip():
                    azure_subs.add(m.group(1).strip())

    # AWS scope
    aws_posture = getattr(summary, "aws_posture", None)
    aws_accounts: set[str] = set()
    aws_regions: set[str] = set()
    if aws_posture is not None:
        base_acct = str(getattr(aws_posture, "account_id", "") or "").strip()
        if base_acct:
            aws_accounts.add(base_acct)
        for acct in getattr(aws_posture, "accounts", None) or []:
            if isinstance(acct, str):
                if acct.strip():
                    aws_accounts.add(acct.strip())
            elif isinstance(acct, dict):
                if acct.get("scanned") is False:
                    continue
                aid = str(acct.get("id") or acct.get("account_id") or acct.get("Id") or "").strip()
                if aid:
                    aws_accounts.add(aid)
        for region in getattr(aws_posture, "regions", None) or []:
            r_str = str(region or "").strip()
            if r_str:
                aws_regions.add(r_str)
        if getattr(aws_posture, "collector_errors", None):
            errored_clouds.add("aws")

    aws_identity = getattr(summary, "aws_identity", None)
    if isinstance(aws_identity, dict):
        aid = str(aws_identity.get("account_id") or "").strip()
        if aid:
            aws_accounts.add(aid)

    aws_enabled = bool(getattr(aws_posture, "enabled", False)) if aws_posture is not None else False
    if "aws" in clouds_scanned or aws_enabled or aws_accounts or aws_regions:
        clouds.add("aws")

    # GCP scope
    gcp_posture = getattr(summary, "gcp_posture", None)
    gcp_projects: set[str] = set()
    gcp_project_numbers: dict[str, str] = {}
    if gcp_posture is not None:
        for pid in getattr(gcp_posture, "project_ids", None) or []:
            p_str = str(pid or "").strip()
            if p_str:
                gcp_projects.add(p_str)
        # Best-effort project_id <-> project_number extraction when present
        raw_pnums = getattr(gcp_posture, "project_numbers", None)
        if isinstance(raw_pnums, dict):
            for k, v in raw_pnums.items():
                ks, vs = str(k or "").strip(), str(v or "").strip()
                if ks and vs:
                    gcp_project_numbers[ks] = vs
        raw_gprojects = getattr(gcp_posture, "projects", None)
        if isinstance(raw_gprojects, list):
            for proj in raw_gprojects:
                if isinstance(proj, dict):
                    pid = str(proj.get("project_id") or proj.get("id") or "").strip()
                    pnum = str(proj.get("project_number") or proj.get("number") or "").strip()
                    if pid:
                        gcp_projects.add(pid)
                        if pnum:
                            gcp_project_numbers[pid] = pnum
        gcp_auth = getattr(gcp_posture, "auth", None)
        if isinstance(gcp_auth, dict):
            auth_pnums = gcp_auth.get("project_numbers")
            if isinstance(auth_pnums, dict):
                for k, v in auth_pnums.items():
                    ks, vs = str(k or "").strip(), str(v or "").strip()
                    if ks and vs:
                        gcp_project_numbers.setdefault(ks, vs)
        if getattr(gcp_posture, "collector_errors", None):
            errored_clouds.add("gcp")

    for w in getattr(summary, "workloads", None) or []:
        if str(getattr(w, "cloud", "") or "").strip().lower() != "gcp":
            continue
        rid = str(getattr(w, "resource_id", "") or "").strip()
        m = _GCP_PROJECT_PATH_RE.match(rid)
        raw_ev = getattr(w, "raw_evidence", None)
        if m and isinstance(raw_ev, dict) and m.group(2).isdigit():
            gcp_res = raw_ev.get("gcp_resource") if isinstance(raw_ev.get("gcp_resource"), dict) else {}
            pid = str(raw_ev.get("project_id") or gcp_res.get("project_id") or "").strip()
            if pid and not pid.isdigit():
                gcp_project_numbers.setdefault(pid, m.group(2))

    gcp_enabled = bool(getattr(gcp_posture, "enabled", False)) if gcp_posture is not None else False
    if "gcp" in clouds_scanned or gcp_enabled or gcp_projects:
        clouds.add("gcp")

    # Top-level summary collector_errors (Azure by default unless tagged aws/gcp)
    summary_errors = getattr(summary, "collector_errors", None) or []
    default_err_cloud = "azure" if ("azure" in clouds or not clouds) else sorted(clouds)[0]
    for err in summary_errors:
        inferred = _infer_error_cloud(err, default_err_cloud)
        if inferred:
            errored_clouds.add(inferred)

    gcp_scope: dict[str, Any] = {"project_ids": sorted(gcp_projects)}
    if gcp_project_numbers:
        gcp_scope["project_numbers"] = dict(sorted(gcp_project_numbers.items()))

    return {
        "clouds": sorted(clouds),
        "azure": {"subscription_ids": sorted(azure_subs)},
        "aws": {"account_ids": sorted(aws_accounts), "regions": sorted(aws_regions)},
        "gcp": gcp_scope,
        "errored_clouds": sorted(errored_clouds),
        "scanned_at": scanned_at,
    }


def entry_in_scope(entry: dict[str, Any], scope: dict[str, Any] | None) -> bool:
    """Return True iff the entry's cloud/account/region was cleanly covered by ``scope``."""
    cloud = str(entry.get("cloud") or "").strip().lower()
    if not cloud or not isinstance(scope, dict):
        return False

    errored = {str(c).strip().lower() for c in (scope.get("errored_clouds") or []) if str(c or "").strip()}
    if cloud in errored:
        return False

    scanned_clouds = {str(c).strip().lower() for c in (scope.get("clouds") or []) if str(c or "").strip()}
    if cloud not in scanned_clouds:
        return False

    account_ref = str(entry.get("account_ref") or "").strip().lower()
    region = str(entry.get("region") or "").strip().lower()

    if cloud == "azure":
        sub_ids = {
            str(s).strip().lower()
            for s in ((scope.get("azure") or {}).get("subscription_ids") or [])
            if str(s or "").strip()
        }
        if account_ref and account_ref not in sub_ids:
            return False
        return True

    if cloud == "aws":
        aws_scope = scope.get("aws") or {}
        acct_ids = {
            _normalize_aws_account_id(a)
            for a in (aws_scope.get("account_ids") or [])
            if str(a or "").strip()
        }
        regions = {
            str(r).strip().lower()
            for r in (aws_scope.get("regions") or [])
            if str(r or "").strip()
        }
        norm_acct = _normalize_aws_account_id(account_ref) if account_ref else ""
        if norm_acct and norm_acct not in acct_ids:
            return False
        if region and region not in regions:
            return False
        return True

    if cloud == "gcp":
        gcp_scope = scope.get("gcp") or {}
        proj_ids = {
            str(p).strip().lower()
            for p in (gcp_scope.get("project_ids") or [])
            if str(p or "").strip()
        }
        num_to_id = _extract_gcp_project_map_from_scope(scope)
        all_gcp_ids = set(proj_ids) | set(num_to_id.keys()) | set(num_to_id.values())
        if account_ref and account_ref not in all_gcp_ids:
            return False
        return True

    return False


def detect_drift(
    entry: dict[str, Any],
    record: dict[str, Any],
    *,
    match_tier: int,
) -> list[dict[str, str]]:
    """Compare a matched entry against its discovered record and return attribute conflicts."""
    conflicts: list[dict[str, str]] = []

    # 1. Owner mismatch (case-insensitive, only when both non-empty)
    decl_owner = str(entry.get("owner") or "").strip()
    obs_owner = str(record.get("owner") or "").strip()
    if decl_owner and obs_owner and decl_owner.lower() != obs_owner.lower():
        conflicts.append({"field": "owner", "declared": decl_owner, "observed": obs_owner})

    # 2. Model mismatch (declared model absent from observed models, only when both known)
    decl_model = str(entry.get("model") or "").strip()
    raw_models = record.get("models")
    obs_models: list[str] = []
    if isinstance(raw_models, (list, tuple)):
        obs_models = [str(m).strip() for m in raw_models if str(m or "").strip()]
    elif isinstance(raw_models, str) and raw_models.strip():
        obs_models = [raw_models.strip()]
    if not obs_models:
        fallback_model = str(record.get("model") or "").strip()
        if fallback_model:
            obs_models = [fallback_model]

    if decl_model and obs_models:
        obs_low = {m.lower() for m in obs_models}
        if decl_model.lower() not in obs_low:
            parts = [p.strip() for p in re.split(r"[,;]+", decl_model) if p.strip()]
            if not parts or not all(p.lower() in obs_low for p in parts):
                conflicts.append(
                    {
                        "field": "model",
                        "declared": decl_model,
                        "observed": ", ".join(obs_models),
                    }
                )

    # 3. Name rename (Tier-1 match with a different normalized name; informational)
    if match_tier == 1:
        decl_name = str(entry.get("name") or "").strip()
        obs_name = str(record.get("name") or "").strip()
        if decl_name and obs_name and normalize_name(decl_name) != normalize_name(obs_name):
            conflicts.append({"field": "name", "declared": decl_name, "observed": obs_name})

    # 4. Status contradiction (declared retired or rejected while workload has active traffic)
    decl_status = str(entry.get("declared_status") or "").strip().lower()
    has_traffic = bool(record.get("has_active_traffic", False))
    if decl_status in {"retired", "rejected"} and has_traffic:
        conflicts.append(
            {
                "field": "status_contradiction",
                "declared": decl_status,
                "observed": "active_traffic",
            }
        )

    return conflicts


def absence_update(
    prev: dict[str, Any] | None,
    *,
    entry_in_scope: bool,
    matched: bool,
    scanned_at: str,
) -> dict[str, Any]:
    """Update absence counters for an imported entry across distinct in-scope scans.

    Counts distinct ``scanned_at`` values only (calling twice for the same scan will not
    double count), ignores out-of-scope scans, and resets to zero upon a match.
    """
    if matched:
        return {
            "missed_scans": 0,
            "first_missed_at": "",
            "last_counted_scan_at": "",
        }

    prev_dict = dict(prev or {})
    prev_missed = int(prev_dict.get("missed_scans") or 0)
    prev_first = str(prev_dict.get("first_missed_at") or "").strip()
    prev_last = str(
        prev_dict.get("last_counted_scan_at") or prev_dict.get("last_missed_scan_at") or ""
    ).strip()

    if not entry_in_scope:
        return {
            "missed_scans": prev_missed,
            "first_missed_at": prev_first,
            "last_counted_scan_at": prev_last,
        }

    scan_ts = str(scanned_at or "").strip()
    if not scan_ts:
        return {
            "missed_scans": prev_missed,
            "first_missed_at": prev_first,
            "last_counted_scan_at": prev_last,
        }

    scan_norm = _norm_ts(scan_ts)
    seen_norms = {n for n in (_norm_ts(prev_last), _norm_ts(prev_first)) if n}
    if prev_missed > 0 and scan_norm in seen_norms:
        return {
            "missed_scans": prev_missed,
            "first_missed_at": prev_first,
            "last_counted_scan_at": prev_last or prev_first,
        }

    return {
        "missed_scans": prev_missed + 1,
        "first_missed_at": prev_first or scan_ts,
        "last_counted_scan_at": scan_ts,
    }


def _make_item(
    *,
    kind: str,
    entry_id: str,
    asset_id: str,
    name: str,
    cloud: str,
    account_ref: str,
    reconciliation_status: str,
    match_tier: int | None = None,
    attribute_conflicts: list[dict[str, str]] | None = None,
    candidates: list[dict[str, Any]] | None = None,
    declared_status: str = "",
    governance_state: str = "",
    missed_scans: int = 0,
    first_missed_at: str = "",
    reason: str = "",
) -> dict[str, Any]:
    return {
        "kind": kind,
        "entry_id": entry_id,
        "asset_id": asset_id,
        "name": name,
        "cloud": cloud,
        "account_ref": account_ref,
        "reconciliation_status": reconciliation_status,
        "match_tier": match_tier,
        "attribute_conflicts": list(attribute_conflicts or []),
        "candidates": list(candidates or []),
        "declared_status": declared_status,
        "governance_state": governance_state,
        "missed_scans": missed_scans,
        "first_missed_at": first_missed_at,
        "reason": reason,
    }


def reconcile(
    entries: list[dict[str, Any]],
    records: list[dict[str, Any]],
    *,
    scope: dict[str, Any] | None = None,
    confirmed_links: dict[str, str] | None = None,
    rejected_pairs: set[tuple[str, str]] | None = None,
    absence: dict[str, dict[str, Any]] | None = None,
    now: datetime,
) -> dict[str, Any]:
    """Reconcile declared customer entries against discovered cloud records deterministically.

    Returns ``{"items": [...], "summary": {...}, "matches": {entry_id: {"asset_id", "tier"}}}``.
    Every entry and every record receives exactly one reconciliation status.
    """
    confirmed = dict(confirmed_links or {})
    rejected = set(rejected_pairs or set())
    absence_map = dict(absence or {})
    now_utc = _to_utc(now)

    entries_list = list(entries or [])
    records_list = list(records or [])
    record_keys: list[tuple[str, str, dict[str, Any]]] = []
    records_by_key: dict[str, dict[str, Any]] = {}
    aid_to_rkey: dict[str, str] = {}
    for idx, rec in enumerate(records_list):
        aid = str(rec.get("asset_id") or "").strip()
        rkey = aid if aid else f"__rec_{idx}"
        record_keys.append((rkey, aid, rec))
        records_by_key[rkey] = rec
        if aid:
            aid_to_rkey[aid] = rkey

    entry_keys: list[tuple[str, str, dict[str, Any]]] = []
    entries_by_key: dict[str, dict[str, Any]] = {}
    for idx, ent in enumerate(entries_list):
        eid = str(ent.get("entry_id") or "").strip()
        ekey = eid if eid else f"__entry_{idx}"
        entry_keys.append((ekey, eid, ent))
        entries_by_key[ekey] = ent

    gcp_num_to_id = _build_gcp_project_number_map(scope, records_list)

    # Precompute normalized attributes and O(1) lookup indexes on records
    rec_meta: dict[str, dict[str, str]] = {}
    rkeys_by_rid: dict[str, list[str]] = {}
    rkeys_by_gcp_rid: dict[str, list[str]] = {}
    rkeys_by_cloud_acct_name: dict[tuple[str, str, str], list[str]] = {}
    rkeys_by_cloud_name: dict[tuple[str, str], list[str]] = {}
    rkeys_by_name: dict[str, list[str]] = {}

    for rkey, aid, rec in record_keys:
        r_cloud = str(rec.get("cloud") or "").strip().lower()
        r_rid = _norm_resource_id(rec.get("resource_id"))
        r_gcp_rid = _canonicalize_gcp_resource_id(r_rid, gcp_num_to_id) if r_cloud == "gcp" else r_rid
        r_acct = str(rec.get("account_ref") or "").strip().lower()
        r_canon_acct = _canonicalize_account_ref(r_cloud, r_acct, gcp_num_to_id)
        r_norm_name = normalize_name(str(rec.get("name") or ""))
        rec_meta[rkey] = {
            "asset_id": aid,
            "cloud": r_cloud,
            "rid": r_rid,
            "gcp_rid": r_gcp_rid,
            "acct": r_canon_acct,
            "norm_name": r_norm_name,
            "rtype": str(rec.get("resource_type") or "").strip(),
            "name": str(rec.get("name") or "").strip(),
        }
        if r_rid:
            rkeys_by_rid.setdefault(r_rid, []).append(rkey)
            if r_cloud == "gcp" and r_gcp_rid:
                rkeys_by_gcp_rid.setdefault(r_gcp_rid, []).append(rkey)
        if r_norm_name:
            rkeys_by_name.setdefault(r_norm_name, []).append(rkey)
            if r_cloud:
                rkeys_by_cloud_name.setdefault((r_cloud, r_norm_name), []).append(rkey)
                if r_canon_acct:
                    rkeys_by_cloud_acct_name.setdefault((r_cloud, r_canon_acct, r_norm_name), []).append(rkey)

    has_rejected = bool(rejected)
    rejected_by_eid: dict[str, set[str]] = {}
    if has_rejected:
        for rej_eid, rej_aid in rejected:
            rejected_by_eid.setdefault(rej_eid, set()).add(rej_aid)

    # Phase 1: Tiers 1-3 per entry (track single matches and candidate lists)
    single_tier_matches: dict[str, tuple[str, int]] = {}
    ambiguous_candidates: dict[str, tuple[int, list[dict[str, Any]]]] = {}

    for ekey, eid, entry in entry_keys:
        e_cloud = str(entry.get("cloud") or "").strip().lower()
        e_platform = str(entry.get("platform") or "").strip()
        e_acct_raw = str(entry.get("account_ref") or "").strip().lower()
        e_acct = _canonicalize_account_ref(e_cloud, e_acct_raw, gcp_num_to_id)
        e_rid = _norm_resource_id(entry.get("resource_id"))
        e_gcp_rid = _canonicalize_gcp_resource_id(e_rid, gcp_num_to_id) if e_cloud in {"gcp", ""} else e_rid
        e_norm_name = normalize_name(str(entry.get("name") or ""))
        e_rtype = str(entry.get("resource_type") or "").strip()
        rej_aids = rejected_by_eid.get(eid) if has_rejected else None

        # Tier 1a: Confirmed link wins
        linked_aid = str(confirmed.get(eid) or "").strip() if eid else ""
        if linked_aid and linked_aid in aid_to_rkey:
            single_tier_matches[ekey] = (aid_to_rkey[linked_aid], 1)
            continue

        # Tier 1b: Exact normalized resource_id (including GCP project_id <-> project_number)
        if e_rid:
            raw_t1: list[str] = list(rkeys_by_rid.get(e_rid, ()))
            if e_cloud in {"gcp", ""}:
                for rk in rkeys_by_gcp_rid.get(e_gcp_rid, ()):
                    if rk not in raw_t1:
                        raw_t1.append(rk)
            t1_hits = [rk for rk in raw_t1 if not (rej_aids and rec_meta[rk]["asset_id"] in rej_aids)]
            if len(t1_hits) == 1:
                single_tier_matches[ekey] = (t1_hits[0], 1)
                continue
            if len(t1_hits) > 1:
                ambiguous_candidates[ekey] = (
                    1,
                    [
                        {"asset_id": rec_meta[rk]["asset_id"], "name": rec_meta[rk]["name"], "score": 1.0}
                        for rk in sorted(t1_hits, key=lambda rk: rec_meta[rk]["asset_id"])
                    ][:MAX_FUZZY_CANDIDATES],
                )
                continue

        # Platform-set blank-cloud entries (explicit non-cloud tools) are DECLARED_EXTERNAL
        # and are never auto-matched or offered as exact-name candidates for cloud workloads.
        if not e_cloud and e_platform:
            continue

        # Tier 2: same cloud + same account_ref (case-insensitive) + same normalized name + compatible resource_type
        if e_cloud and e_acct and e_norm_name:
            t2_hits = [
                rk
                for rk in rkeys_by_cloud_acct_name.get((e_cloud, e_acct, e_norm_name), ())
                if not (rej_aids and rec_meta[rk]["asset_id"] in rej_aids)
                and resource_types_compatible(e_rtype, rec_meta[rk]["rtype"])
            ]
            if len(t2_hits) == 1:
                single_tier_matches[ekey] = (t2_hits[0], 2)
                continue
            if len(t2_hits) > 1:
                ambiguous_candidates[ekey] = (
                    2,
                    [
                        {"asset_id": rec_meta[rk]["asset_id"], "name": rec_meta[rk]["name"], "score": 0.9}
                        for rk in sorted(t2_hits, key=lambda rk: rec_meta[rk]["asset_id"])
                    ][:MAX_FUZZY_CANDIDATES],
                )
                continue

        # Tier 3: same cloud + same normalized name, account_ref empty on entry, exactly one candidate
        if e_cloud and not e_acct_raw and e_norm_name:
            t3_hits = [
                rk
                for rk in rkeys_by_cloud_name.get((e_cloud, e_norm_name), ())
                if not (rej_aids and rec_meta[rk]["asset_id"] in rej_aids)
                and resource_types_compatible(e_rtype, rec_meta[rk]["rtype"])
            ]
            if len(t3_hits) == 1:
                single_tier_matches[ekey] = (t3_hits[0], 3)
                continue
            if len(t3_hits) > 1:
                ambiguous_candidates[ekey] = (
                    3,
                    [
                        {"asset_id": rec_meta[rk]["asset_id"], "name": rec_meta[rk]["name"], "score": 0.8}
                        for rk in sorted(t3_hits, key=lambda rk: rec_meta[rk]["asset_id"])
                    ][:MAX_FUZZY_CANDIDATES],
                )
                continue

        # Blank-cloud, no-platform, no-account entry with exact normalized name across clouds:
        # never auto-match; surface as MATCH_CANDIDATE even when unique.
        if not e_cloud and not e_acct_raw and e_norm_name:
            blank_hits = [
                rk
                for rk in rkeys_by_name.get(e_norm_name, ())
                if not (rej_aids and rec_meta[rk]["asset_id"] in rej_aids)
                and resource_types_compatible(e_rtype, rec_meta[rk]["rtype"])
            ]
            if blank_hits:
                ambiguous_candidates[ekey] = (
                    3,
                    [
                        {"asset_id": rec_meta[rk]["asset_id"], "name": rec_meta[rk]["name"], "score": 0.8}
                        for rk in sorted(blank_hits, key=lambda rk: rec_meta[rk]["asset_id"])
                    ][:MAX_FUZZY_CANDIDATES],
                )
                continue

    # Phase 2: Detect DUPLICATE_CONFLICT (2+ entries -> 1 record at Tier 1-3)
    asset_to_entries: dict[str, list[tuple[str, int]]] = {}
    for ekey, (rkey, tier) in single_tier_matches.items():
        asset_to_entries.setdefault(rkey, []).append((ekey, tier))

    ekey_to_eid = {ekey: eid for ekey, eid, _ in entry_keys}
    rkey_to_aid = {rkey: aid for rkey, aid, _ in record_keys}

    matches: dict[str, dict[str, Any]] = {}
    matched_entries: dict[str, tuple[str, int]] = {}
    matched_records: dict[str, tuple[str, int, str, list[dict[str, str]]]] = {}
    duplicate_entries: dict[str, tuple[str, int]] = {}
    duplicate_assets: set[str] = set()

    for rkey, paired in asset_to_entries.items():
        if len(paired) == 1:
            ekey, tier = paired[0]
            conflicts = detect_drift(entries_by_key[ekey], records_by_key[rkey], match_tier=tier)
            status = "MATCHED_WITH_DRIFT" if conflicts else "MATCHED"
            matched_entries[ekey] = (rkey, tier)
            matched_records[rkey] = (ekey, tier, status, conflicts)
            eid = ekey_to_eid[ekey]
            if eid:
                matches[eid] = {"asset_id": rkey_to_aid[rkey], "tier": tier}
        else:
            duplicate_assets.add(rkey)
            for ekey, tier in paired:
                duplicate_entries[ekey] = (rkey, tier)

    taken_assets = set(matched_records.keys()) | duplicate_assets

    # Precompute Tier-4 fuzzy pool once for available unmatched records, sorted by asset_id
    # so top-5 dynamic score cutoffs preserve exact (-score, asset_id) tie-breaking.
    fuzzy_pool_all: list[tuple[str, str, str, int, int, tuple[int, ...], difflib.SequenceMatcher[str]]] = []
    fuzzy_pool_by_cloud: dict[
        str, list[tuple[str, str, str, int, int, tuple[int, ...], difflib.SequenceMatcher[str]]]
    ] = {}
    seen_fuzzy_aids: set[str] = set()
    unique_fuzzy_aids = True
    for rkey, aid, _rec in record_keys:
        if rkey in taken_assets:
            continue
        rm = rec_meta[rkey]
        r_base = _fuzzy_base_name(rm["name"])
        if not r_base:
            continue
        if aid in seen_fuzzy_aids:
            unique_fuzzy_aids = False
        seen_fuzzy_aids.add(aid)
        mask_b, counts_b, _ = _fuzzy_signature(r_base)
        sm = difflib.SequenceMatcher(None, "", r_base)
        entry_tuple = (rkey, aid, rm["name"], len(r_base), mask_b, counts_b, sm)
        fuzzy_pool_all.append(entry_tuple)
        if rm["cloud"]:
            fuzzy_pool_by_cloud.setdefault(rm["cloud"], []).append(entry_tuple)

    fuzzy_pool_all.sort(key=lambda t: t[1])
    for cloud_pool in fuzzy_pool_by_cloud.values():
        cloud_pool.sort(key=lambda t: t[1])

    # Phase 3: Build entry items (running prefiltered Tier-4 fuzzy on remaining entries)
    entry_items: list[dict[str, Any]] = []
    candidate_record_tiers: dict[str, int] = {}
    for ekey, eid, entry in entry_keys:
        e_name = str(entry.get("name") or "").strip()
        e_cloud = str(entry.get("cloud") or "").strip().lower()
        e_platform = str(entry.get("platform") or "").strip()
        e_acct = str(entry.get("account_ref") or "").strip()
        e_decl = str(entry.get("declared_status") or "").strip().lower()

        if ekey in matched_entries:
            rkey, tier = matched_entries[ekey]
            _, _, status, conflicts = matched_records[rkey]
            rec = records_by_key[rkey]
            entry_items.append(
                _make_item(
                    kind="entry",
                    entry_id=eid,
                    asset_id=rkey_to_aid[rkey],
                    name=e_name,
                    cloud=e_cloud,
                    account_ref=e_acct,
                    reconciliation_status=status,
                    match_tier=tier,
                    attribute_conflicts=conflicts,
                    declared_status=e_decl,
                    governance_state=str(rec.get("governance_state") or "").strip(),
                )
            )
            continue

        if ekey in duplicate_entries:
            rkey, tier = duplicate_entries[ekey]
            rec = records_by_key[rkey]
            entry_items.append(
                _make_item(
                    kind="entry",
                    entry_id=eid,
                    asset_id=rkey_to_aid[rkey],
                    name=e_name,
                    cloud=e_cloud,
                    account_ref=e_acct,
                    reconciliation_status="DUPLICATE_CONFLICT",
                    match_tier=tier,
                    declared_status=e_decl,
                    governance_state=str(rec.get("governance_state") or "").strip(),
                )
            )
            continue

        if ekey in ambiguous_candidates:
            cand_tier, cands = ambiguous_candidates[ekey]
            for cand in cands:
                rk = aid_to_rkey.get(str(cand.get("asset_id") or ""))
                if rk and rk not in taken_assets:
                    candidate_record_tiers[rk] = min(cand_tier, candidate_record_tiers.get(rk, cand_tier))
            entry_items.append(
                _make_item(
                    kind="entry",
                    entry_id=eid,
                    asset_id="",
                    name=e_name,
                    cloud=e_cloud,
                    account_ref=e_acct,
                    reconciliation_status="MATCH_CANDIDATE",
                    match_tier=cand_tier,
                    candidates=cands,
                    declared_status=e_decl,
                )
            )
            continue

        # Tier 4 fuzzy matching (never auto-matches) against available unmatched records.
        # Platform-set blank-cloud entries (explicit off-cloud tools) stay DECLARED_EXTERNAL.
        fuzzy_hits: list[tuple[float, str, str, str]] = []
        if e_name and not (not e_cloud and e_platform):
            e_base = _fuzzy_base_name(e_name)
            if e_base:
                la = len(e_base)
                mask_a, _counts_a, items_a = _fuzzy_signature(e_base)
                pool = fuzzy_pool_by_cloud.get(e_cloud, ()) if e_cloud else fuzzy_pool_all
                rej_aids = rejected_by_eid.get(eid) if has_rejected else None
                min_ratio_int = 85_000
                have_full_top = False
                for rkey, aid, r_name, lb, mask_b, counts_b, sm in pool:
                    if rej_aids and aid in rej_aids:
                        continue
                    total = la + lb
                    min_m = (total * min_ratio_int + 199_999) // 200_000
                    if (la if la < lb else lb) < min_m:
                        continue
                    if la - (mask_a & ~mask_b).bit_count() < min_m:
                        continue
                    if lb - (mask_b & ~mask_a).bit_count() < min_m:
                        continue
                    m_max = 0
                    for ci, ca in items_a:
                        cb = counts_b[ci]
                        if cb:
                            m_max += ca if ca < cb else cb
                    if m_max < min_m:
                        continue
                    sm.set_seq1(e_base)
                    sim = sm.ratio()
                    if sim >= FUZZY_SIMILARITY_THRESHOLD:
                        rscore = round(sim, 3)
                        if not have_full_top:
                            fuzzy_hits.append((rscore, aid, r_name, rkey))
                            if unique_fuzzy_aids and len(fuzzy_hits) == MAX_FUZZY_CANDIDATES:
                                fuzzy_hits.sort(key=lambda h: (-h[0], h[1]))
                                have_full_top = True
                                min_ratio_int = max(85_000, int(round(fuzzy_hits[-1][0] * 100_000)) + 49)
                        elif rscore > fuzzy_hits[-1][0]:
                            fuzzy_hits.append((rscore, aid, r_name, rkey))
                            fuzzy_hits.sort(key=lambda h: (-h[0], h[1]))
                            del fuzzy_hits[MAX_FUZZY_CANDIDATES:]
                            min_ratio_int = max(85_000, int(round(fuzzy_hits[-1][0] * 100_000)) + 49)

        if fuzzy_hits:
            fuzzy_hits.sort(key=lambda h: (-h[0], h[1]))
            top_hits = fuzzy_hits[:MAX_FUZZY_CANDIDATES]
            fuzzy_cands = [{"asset_id": aid, "name": r_name, "score": score} for score, aid, r_name, _rk in top_hits]
            for _score, _aid, _r_name, rk in top_hits:
                candidate_record_tiers[rk] = min(4, candidate_record_tiers.get(rk, 4))
            entry_items.append(
                _make_item(
                    kind="entry",
                    entry_id=eid,
                    asset_id="",
                    name=e_name,
                    cloud=e_cloud,
                    account_ref=e_acct,
                    reconciliation_status="MATCH_CANDIDATE",
                    match_tier=4,
                    candidates=fuzzy_cands,
                    declared_status=e_decl,
                )
            )
            continue

        # Unmatched entry classification
        abs_info = absence_map.get(eid) or {}
        missed_scans = int(abs_info.get("missed_scans") or 0)
        first_missed_at = str(abs_info.get("first_missed_at") or "").strip()
        e_rid = _norm_resource_id(entry.get("resource_id"))
        reason = ""

        if e_decl == "planned":
            status = "PLANNED"
        elif not e_cloud and (e_platform or (not e_acct and not e_rid)):
            status = "DECLARED_EXTERNAL"
        elif not e_cloud:
            status = "COVERAGE_GAP"
            reason = "cloud unknown"
        elif not entry_in_scope(entry, scope):
            status = "COVERAGE_GAP"
        else:
            first_dt = _parse_utc(first_missed_at)
            if (
                missed_scans >= RETIREMENT_MIN_MISSED_SCANS
                and first_dt is not None
                and (now_utc - first_dt) >= timedelta(days=RETIREMENT_MIN_DAYS)
            ):
                status = "POSSIBLY_RETIRED"
            else:
                status = "THEIRS_ONLY"

        entry_items.append(
            _make_item(
                kind="entry",
                entry_id=eid,
                asset_id="",
                name=e_name,
                cloud=e_cloud,
                account_ref=e_acct,
                reconciliation_status=status,
                match_tier=None,
                declared_status=e_decl,
                missed_scans=missed_scans,
                first_missed_at=first_missed_at,
                reason=reason,
            )
        )

    # Phase 4: Build record items
    has_entries = len(entries_list) > 0
    record_items: list[dict[str, Any]] = []
    for rkey, aid, rec in record_keys:
        r_name = str(rec.get("name") or "").strip()
        r_cloud = str(rec.get("cloud") or "").strip().lower()
        r_acct = str(rec.get("account_ref") or "").strip()
        r_gov = str(rec.get("governance_state") or "").strip()

        if rkey in matched_records:
            ekey, tier, status, conflicts = matched_records[rkey]
            ent = entries_by_key[ekey]
            record_items.append(
                _make_item(
                    kind="record",
                    entry_id=ekey_to_eid[ekey],
                    asset_id=aid,
                    name=r_name,
                    cloud=r_cloud,
                    account_ref=r_acct,
                    reconciliation_status=status,
                    match_tier=tier,
                    attribute_conflicts=conflicts,
                    declared_status=str(ent.get("declared_status") or "").strip().lower(),
                    governance_state=r_gov,
                )
            )
        elif rkey in duplicate_assets:
            record_items.append(
                _make_item(
                    kind="record",
                    entry_id="",
                    asset_id=aid,
                    name=r_name,
                    cloud=r_cloud,
                    account_ref=r_acct,
                    reconciliation_status="DUPLICATE_CONFLICT",
                    match_tier=None,
                    governance_state=r_gov,
                )
            )
        elif rkey in candidate_record_tiers:
            record_items.append(
                _make_item(
                    kind="record",
                    entry_id="",
                    asset_id=aid,
                    name=r_name,
                    cloud=r_cloud,
                    account_ref=r_acct,
                    reconciliation_status="MATCH_CANDIDATE",
                    match_tier=candidate_record_tiers[rkey],
                    governance_state=r_gov,
                )
            )
        else:
            record_items.append(
                _make_item(
                    kind="record",
                    entry_id="",
                    asset_id=aid,
                    name=r_name,
                    cloud=r_cloud,
                    account_ref=r_acct,
                    reconciliation_status="OURS_ONLY" if has_entries else "",
                    match_tier=None,
                    governance_state=r_gov,
                )
            )

    items = [*entry_items, *record_items]

    # Phase 5: Summary counts without double-counting matched pairs
    summary: dict[str, int] = {status: 0 for status in RECONCILIATION_STATUSES}
    for item in entry_items:
        st = item["reconciliation_status"]
        if st in summary:
            summary[st] += 1
    for item in record_items:
        if item["reconciliation_status"] == "OURS_ONLY":
            summary["OURS_ONLY"] += 1

    return {
        "items": items,
        "summary": summary,
        "matches": matches,
    }
