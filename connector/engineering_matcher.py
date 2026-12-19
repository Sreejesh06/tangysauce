"""Pure, stateless hybrid matching engine for Cloud Discovery vs. SCM/IaC/CI-CD/MCP.

No database I/O, no cloud API calls, and no LLM adjudication. All matching decisions
are deterministic, explainable, and enforce hard disqualifiers before any tier scoring.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from difflib import SequenceMatcher
import hashlib
import json
import re
from typing import Any, Literal, Mapping, Sequence

from analyzer.iac_drift import evaluate_iac_drift
from collectors.iac_core import _canonicalize_resource_type, _types_match
from models import DiscoveredWorkload

CoverageLevel = Literal["NONE", "PARTIAL", "TRUNCATED", "COMPLETE"]
ReconciliationState = Literal[
    "MATCHED_DECLARED",
    "MATCHED_ENGINEERED_DETERMINISTIC",
    "MATCHED_ENGINEERED_STRUCTURAL",
    "PROVIDER_MANAGED_IMPLICIT",
    "INHERITED_CHILD",
    "UNATTRIBUTED_COVERAGE_GAP",
    "UNMATCHED_SHADOW",
]
IntegrityDriftState = Literal[
    "IN_SYNC",
    "CONFIG_DRIFTED",
    "SUBSTANTIAL_MODIFICATION",
    "IAC_LINK_BROKEN",
    "WAIVER_EXPIRED",
    "POLICY_VIOLATION_ACTIVE",
    "RESURRECTED",
]

_K8S_HOSTED_CLOUDS = frozenset({"aws", "azure", "gcp"})
_PROVIDER_DEFAULT_TYPE_TOKENS = (
    "foundation-model",
    "foundation_model",
    "bedrock/foundation-model",
    "system-inference-profile",
)
_CHILD_RESOURCE_TYPES: dict[str, str] = {
    "microsoft.cognitiveservices/accounts/deployments": "microsoft.cognitiveservices/accounts",
    "microsoft.cognitiveservices/accounts/projects": "microsoft.cognitiveservices/accounts",
    "aws::sagemaker::endpointconfig": "aws::sagemaker::endpoint",
    "aws::sagemaker::trainingjob": "aws::sagemaker::domain",
}
_HUMAN_CLICKOPS_RE = re.compile(
    r"(?:@|\buser\b|\bassumed-role/[^\s]*(?:admin|sso|awsreservedsso))",
    re.IGNORECASE,
)
_ARN_ACCOUNT_REGION_RE = re.compile(r"^arn:aws[a-z\-]*:[^:]*:([a-z0-9\-]*):(\d{12}):")
_AZURE_SUB_RG_RE = re.compile(r"/subscriptions/([^/]+)/resourcegroups/([^/]+)", re.IGNORECASE)
_GCP_PROJ_LOC_RE = re.compile(r"projects/([^/]+)(?:/locations/([^/]+))?", re.IGNORECASE)


@dataclass(frozen=True)
class SCMCoverageScope:
    cloud: str
    coverage_level: CoverageLevel
    repos_total: int = 0
    repos_scanned: int = 0
    repos_stale: int = 0
    repos_errored: int = 0
    repos_truncated: int = 0
    configured_providers: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "cloud": self.cloud,
            "coverage_level": self.coverage_level,
            "repos_total": self.repos_total,
            "repos_scanned": self.repos_scanned,
            "repos_stale": self.repos_stale,
            "repos_errored": self.repos_errored,
            "repos_truncated": self.repos_truncated,
            "configured_providers": list(self.configured_providers),
        }


@dataclass
class AssetMatchOutcome:
    asset_id: str
    workload_id: str
    reconciliation_state: ReconciliationState
    match_tier: int | None
    match_confidence: float
    coverage_level: CoverageLevel
    iac_matched: bool
    iac_source: str
    matched_declaration: dict[str, Any] | None = None
    matched_repo: dict[str, Any] | None = None
    parent_asset_id: str = ""
    has_positive_shadow: bool = False
    positive_shadow_reasons: list[str] = field(default_factory=list)
    untrusted_origin: bool = False
    duplicate_conflict: bool = False
    conflict_candidates: list[dict[str, Any]] = field(default_factory=list)
    consumer_refs: list[dict[str, Any]] = field(default_factory=list)
    mcp_manifest_sha256: str = ""
    owner_hint: str = ""
    team_hint: str = ""
    iac_drift: list[dict[str, Any]] = field(default_factory=list)
    explanation: dict[str, Any] = field(default_factory=dict)


@dataclass
class HybridMatchResult:
    outcomes_by_asset: dict[str, AssetMatchOutcome] = field(default_factory=dict)
    coverage_by_cloud: dict[str, SCMCoverageScope] = field(default_factory=dict)
    declared_not_deployed: list[dict[str, Any]] = field(default_factory=list)
    external_saas_code_only: list[dict[str, Any]] = field(default_factory=list)
    duplicate_conflicts: list[dict[str, Any]] = field(default_factory=list)


def _workload_cloud(w: DiscoveredWorkload) -> str:
    c = str(getattr(w, "cloud", "") or "").strip().lower()
    if c:
        return c
    rid = str(getattr(w, "resource_id", "") or "").strip().lower()
    if rid.startswith("arn:aws"):
        return "aws"
    if rid.startswith("projects/"):
        return "gcp"
    return "azure"


def _extract_scope_and_region(resource_id: str, location: str, cloud: str) -> tuple[set[str], str]:
    """Return `(scope_tokens_lowercase, region_lowercase)` for a cloud resource."""
    scopes: set[str] = set()
    region = str(location or "").strip().lower()
    rid = str(resource_id or "").strip()
    if cloud == "aws":
        m = _ARN_ACCOUNT_REGION_RE.match(rid)
        if m:
            if m.group(1) and not region:
                region = m.group(1).lower()
            if m.group(2):
                scopes.add(m.group(2).lower())
    elif cloud == "azure":
        m = _AZURE_SUB_RG_RE.search(rid)
        if m:
            scopes.add(m.group(1).lower())
            scopes.add(m.group(2).lower())
    elif cloud == "gcp":
        m = _GCP_PROJ_LOC_RE.search(rid)
        if m:
            scopes.add(m.group(1).lower())
            if m.group(2) and not region:
                region = m.group(2).lower()
    return scopes, region


def _norm_tags(w: DiscoveredWorkload) -> dict[str, str]:
    out: dict[str, str] = {}
    raw_tags = getattr(w, "tags", None)
    if isinstance(raw_tags, dict):
        for k, v in raw_tags.items():
            ks = str(k or "").strip().lower()
            vs = str(v or "").strip()
            if ks and vs:
                out[ks] = vs
    return out


def _repo_is_untrusted(repo: Mapping[str, Any]) -> bool:
    if bool(repo.get("archived")):
        return True
    if bool(repo.get("is_fork")):
        return True
    if repo.get("is_protected_branch") is False:
        return True
    return False


def _format_decl_source(decl: Mapping[str, Any]) -> str:
    repo_url = str(decl.get("repo_url") or "").strip()
    commit_sha = str(decl.get("commit_sha") or "").strip()
    fp = str(decl.get("file_path") or "").strip()
    ln = decl.get("line")
    addr = str(decl.get("address") or decl.get("logical_id") or "").strip()
    loc = f"{fp}:{ln}" if (fp and ln) else (fp or addr)
    if repo_url and commit_sha and loc:
        return f"{repo_url}@{commit_sha[:12]}:{loc}"
    if repo_url and loc:
        return f"{repo_url}:{loc}"
    return loc


def _source_ref(decl: Mapping[str, Any], repo: Mapping[str, Any] | None) -> dict[str, Any]:
    return {
        "repo": str((repo or {}).get("full_name") or ""),
        "branch": str((repo or {}).get("default_branch") or "main"),
        "commit_sha": str(decl.get("commit_sha") or (repo or {}).get("commit_sha") or ""),
        "file_path": str(decl.get("file_path") or ""),
        "line": decl.get("line"),
        "iac_format": str(decl.get("iac_format") or ""),
        "address": str(decl.get("address") or decl.get("logical_id") or ""),
        "stale": bool(decl.get("stale") or (repo or {}).get("stale")),
        "untrusted_origin": _repo_is_untrusted(repo) if repo else False,
    }


def _scope_disqualified(
    w_scopes: set[str],
    w_region: str,
    decl: Mapping[str, Any],
) -> str | None:
    """Return a disqualifier reason if declaration account/project/region contradicts the workload."""
    decl_region = str(decl.get("region_or_location") or "").strip().lower()
    if w_region and decl_region and w_region != decl_region:
        return f"region_mismatch:{w_region}!={decl_region}"
    decl_scope = str(decl.get("account_or_project_hint") or "").strip().lower()
    if w_scopes and decl_scope and decl_scope not in w_scopes:
        return f"scope_mismatch:{decl_scope}"
    # Also check resource_id_hint scope/region when present (e.g., TF plan JSON).
    rid_hint = str(decl.get("resource_id_hint") or "").strip()
    if rid_hint:
        d_cloud = str(decl.get("cloud") or "").strip().lower()
        d_scopes, d_reg = _extract_scope_and_region(rid_hint, "", d_cloud)
        if w_region and d_reg and w_region != d_reg:
            return f"plan_region_mismatch:{w_region}!={d_reg}"
        if w_scopes and d_scopes and not (w_scopes & d_scopes):
            return f"plan_scope_mismatch:{','.join(sorted(d_scopes))}"
    return None


def build_scm_coverage_scope(
    code_cicd_payload: Mapping[str, Any] | None,
    snapshots: Sequence[Mapping[str, Any]] | None = None,
    *,
    clouds: Sequence[str] = ("azure", "aws", "gcp"),
) -> dict[str, SCMCoverageScope]:
    """Compute honest SCM/IaC coverage per cloud so missing onboarding never creates false shadows."""
    snaps = [s for s in (snapshots or []) if isinstance(s, dict) and str(s.get("status") or "").lower() != "removed"]
    payload = code_cicd_payload if isinstance(code_cicd_payload, dict) else {}
    status = str(payload.get("status") or "not_configured").strip().lower()
    summary = payload.get("summary") if isinstance(payload.get("summary"), dict) else {}
    cov = summary.get("coverage") if isinstance(summary.get("coverage"), dict) else {}
    configured_providers = tuple(str(p) for p in (cov.get("configured_providers") or []) if p)

    repos_from_payload = [r for r in (payload.get("repositories") or []) if isinstance(r, dict)]
    if snaps:
        repos_total = max(len(snaps), int(cov.get("repos_discovered") or len(repos_from_payload)))
        repos_errored = int(cov.get("repos_errored") or sum(1 for r in repos_from_payload if r.get("errors")))
        repos_stale = sum(1 for s in snaps if s.get("stale"))
        repos_truncated = sum(1 for s in snaps if s.get("truncated"))
        repos_scanned = sum(1 for s in snaps if not s.get("stale"))
    else:
        repos_total = len(repos_from_payload)
        repos_errored = sum(1 for r in repos_from_payload if r.get("errors"))
        repos_stale = 0
        repos_truncated = sum(1 for r in repos_from_payload if r.get("truncated"))
        repos_scanned = max(0, repos_total - repos_errored)

    level: CoverageLevel
    if status in {"not_configured", "error", ""} and repos_total == 0:
        level = "NONE"
    elif repos_total == 0:
        level = "NONE"
    elif status == "partial" or repos_errored > 0 or repos_stale > 0:
        level = "PARTIAL"
    elif repos_truncated > 0:
        level = "TRUNCATED"
    else:
        level = "COMPLETE"

    return {
        c.lower(): SCMCoverageScope(
            cloud=c.lower(),
            coverage_level=level,
            repos_total=repos_total,
            repos_scanned=repos_scanned,
            repos_stale=repos_stale,
            repos_errored=repos_errored,
            repos_truncated=repos_truncated,
            configured_providers=configured_providers,
        )
        for c in clouds
    }


def classify_provider_managed_or_child(
    w: DiscoveredWorkload,
    workloads_by_rid: Mapping[str, str],
) -> tuple[str | None, str]:
    """Identify provider-managed defaults and auto-created child resources."""
    rt_low = str(getattr(w, "resource_type", "") or "").strip().lower()
    rid_low = str(getattr(w, "resource_id", "") or "").strip().lower()
    sk_low = str(getattr(w, "service_kind", "") or "").strip().lower()

    # Provider-managed base foundation models & system inference profiles
    if any(tok in rid_low or tok in rt_low or tok in sk_low for tok in _PROVIDER_DEFAULT_TYPE_TOKENS):
        return "PROVIDER_MANAGED_IMPLICIT", ""
    if "bedrock" in rt_low and "/foundation-model/" in rid_low:
        return "PROVIDER_MANAGED_IMPLICIT", ""
    if rt_low == "aws::bedrock::foundationmodel":
        return "PROVIDER_MANAGED_IMPLICIT", ""
    if rt_low == "aws::bedrock::inferenceprofile" and ":inference-profile/us." in rid_low:
        return "PROVIDER_MANAGED_IMPLICIT", ""

    # Child resource linked to parent container/account in the same scan
    parent_type = _CHILD_RESOURCE_TYPES.get(rt_low)
    if parent_type:
        for parent_rid, parent_aid in workloads_by_rid.items():
            if parent_rid and parent_rid != rid_low and rid_low.startswith(parent_rid + "/"):
                return "INHERITED_CHILD", parent_aid
        if "/deployments/" in rid_low or "/projects/" in rid_low:
            prefix = rid_low.rsplit("/deployments/", 1)[0] if "/deployments/" in rid_low else rid_low.rsplit("/projects/", 1)[0]
            if prefix in workloads_by_rid:
                return "INHERITED_CHILD", workloads_by_rid[prefix]

    return None, ""


def has_positive_shadow_signal(
    w: DiscoveredWorkload,
    *,
    untrusted_origin: bool = False,
    iac_link_broken: bool = False,
    created_by_hint: str = "",
) -> tuple[bool, list[str]]:
    """Return `(is_positive_shadow, reasons[])` for concrete shadow AI risk signals."""
    reasons: list[str] = []
    if bool(getattr(w, "is_shadow_ai", False)):
        reasons.append("telemetry_shadow_signal")
    if bool(getattr(w, "is_tag_shadow", False)):
        reasons.append("tag_policy_shadow")
    if untrusted_origin:
        reasons.append("untrusted_code_origin")
    if iac_link_broken:
        reasons.append("iac_orphaned_zombie")
    if created_by_hint and _HUMAN_CLICKOPS_RE.search(created_by_hint):
        reasons.append("human_clickops_principal")
    return bool(reasons), reasons


def compute_workload_baseline(
    w: DiscoveredWorkload,
    *,
    matched_decl: Mapping[str, Any] | None = None,
    mcp_manifest_sha256: str = "",
    risk_tier: str = "medium",
    approver: str = "",
    approval_basis: str = "",
    approved_at: str = "",
) -> dict[str, Any]:
    """Build an immutable approval baseline snapshot for post-approval drift comparison."""
    raw = w.raw_evidence if isinstance(w.raw_evidence, dict) else {}
    models = sorted(str(m) for m in (getattr(w, "models", None) or []) if m)
    public_access = raw.get("public_network_access")
    if public_access is None:
        public_access = getattr(w, "public_endpoint", None)
    disable_local_auth = raw.get("disable_local_auth")
    guardrails = bool(raw.get("guardrail_attached") or raw.get("content_filter_enabled"))
    iam_principal = str(raw.get("iam_principal") or raw.get("identity_principal") or "")
    return {
        "approved_at": approved_at,
        "approver": approver,
        "approval_basis": approval_basis,
        "risk_tier": risk_tier,
        "models": models,
        "public_network_access": public_access,
        "disable_local_auth": disable_local_auth,
        "guardrails_enabled": guardrails,
        "iam_principal": iam_principal,
        "iac_source": _format_decl_source(matched_decl) if matched_decl else "",
        "iac_commit_sha": str((matched_decl or {}).get("commit_sha") or ""),
        "mcp_manifest_sha256": mcp_manifest_sha256,
    }


def diff_approval_baseline(
    baseline: Mapping[str, Any] | None,
    current: Mapping[str, Any],
    *,
    iac_drift: Sequence[Mapping[str, Any]] = (),
    iac_was_matched: bool = False,
    iac_currently_matched: bool = True,
    coverage_complete: bool = False,
) -> tuple[IntegrityDriftState, bool, list[str]]:
    """Compare current runtime/IaC/MCP state against the pinned approval baseline."""
    reasons: list[str] = []
    substantial = False

    if iac_was_matched and not iac_currently_matched and coverage_complete:
        return "IAC_LINK_BROKEN", True, ["removed_from_protected_branch_iac"]

    if iac_drift:
        substantial = True
        for d in iac_drift:
            ctrl = str(d.get("control") or d.get("summary") or "iac_posture_drift")
            reasons.append(f"iac_drift:{ctrl}")

    if not isinstance(baseline, dict) or not baseline:
        if substantial:
            return "SUBSTANTIAL_MODIFICATION", True, reasons
        return "IN_SYNC", False, []

    b_models = sorted(str(m) for m in (baseline.get("models") or []))
    c_models = sorted(str(m) for m in (current.get("models") or []))
    if b_models != c_models and (b_models or c_models):
        substantial = True
        reasons.append(f"model_changed:{','.join(b_models)}->{','.join(c_models)}")

    b_pub = baseline.get("public_network_access")
    c_pub = current.get("public_network_access")
    if b_pub is False and c_pub is True:
        substantial = True
        reasons.append("public_network_access_opened")

    b_local = baseline.get("disable_local_auth")
    c_local = current.get("disable_local_auth")
    if b_local is True and c_local is False:
        substantial = True
        reasons.append("local_auth_reenabled")

    if baseline.get("guardrails_enabled") is True and current.get("guardrails_enabled") is False:
        substantial = True
        reasons.append("guardrails_disabled")

    b_iam = str(baseline.get("iam_principal") or "")
    c_iam = str(current.get("iam_principal") or "")
    if b_iam and c_iam and b_iam != c_iam:
        substantial = True
        reasons.append("iam_principal_changed")

    b_mcp = str(baseline.get("mcp_manifest_sha256") or "")
    c_mcp = str(current.get("mcp_manifest_sha256") or "")
    if b_mcp and c_mcp and b_mcp != c_mcp:
        substantial = True
        reasons.append("mcp_manifest_hash_changed")

    if substantial:
        return "SUBSTANTIAL_MODIFICATION", True, reasons

    b_sha = str(baseline.get("iac_commit_sha") or "")
    c_sha = str(current.get("iac_commit_sha") or "")
    if b_sha and c_sha and b_sha != c_sha:
        return "CONFIG_DRIFTED", False, [f"iac_commit_updated:{c_sha[:8]}"]

    return "IN_SYNC", False, []


def _extract_runtime_mcp_sha256(w: DiscoveredWorkload) -> str:
    raw = w.raw_evidence if isinstance(w.raw_evidence, dict) else {}
    explicit = str(raw.get("mcp_manifest_sha256") or "").strip()
    if explicit:
        return explicit
    mcp_cfg = raw.get("mcp_server")
    if isinstance(mcp_cfg, dict) and mcp_cfg.get("name"):
        canonical = json.dumps(
            {
                "name": str(mcp_cfg.get("name") or ""),
                "transport": str(mcp_cfg.get("transport") or "unknown"),
                "target_host": str(mcp_cfg.get("target_host") or "").lower(),
                "env_keys": sorted(str(k) for k in (mcp_cfg.get("env_keys") or [])),
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return ""


def _repo_sdk_consumes_workload(w: DiscoveredWorkload, repo: Mapping[str, Any]) -> bool:
    """Detect Tier-3 M:N consumer edges (app repo references model/SDK used by cloud workload)."""
    sdks = [str(s).lower() for s in (repo.get("ai_sdks") or []) if s]
    if not sdks:
        return False
    cloud = _workload_cloud(w)
    providers = " ".join(str(p).lower() for p in (getattr(w, "providers", None) or []))
    models = " ".join(str(m).lower() for m in (getattr(w, "models", None) or []))
    if any(s in {"openai", "azure-openai"} for s in sdks) and ("openai" in providers or "gpt-" in models or cloud == "azure"):
        return True
    if any(s in {"boto3", "anthropic", "bedrock"} for s in sdks) and ("bedrock" in providers or cloud == "aws"):
        return True
    if any(s in {"google-cloud-aiplatform", "vertexai", "google-genai"} for s in sdks) and ("vertex" in providers or cloud == "gcp"):
        return True
    return False


def match_engineered_assets(
    workloads: Sequence[DiscoveredWorkload],
    *,
    asset_id_fn: Any,
    snapshots: Sequence[Mapping[str, Any]] | None = None,
    declared_by_asset: Mapping[str, Mapping[str, Any]] | None = None,
    coverage_by_cloud: Mapping[str, SCMCoverageScope] | None = None,
    created_by_by_asset: Mapping[str, str] | None = None,
) -> HybridMatchResult:
    """Reconcile discovered cloud workloads against SCM/IaC/CI-CD/MCP snapshots in one pure pass."""
    snaps = [s for s in (snapshots or []) if isinstance(s, dict) and str(s.get("status") or "").lower() != "removed"]
    declared = declared_by_asset or {}
    cov_map = dict(coverage_by_cloud or {})
    created_hints = created_by_by_asset or {}
    result = HybridMatchResult(coverage_by_cloud=cov_map)

    # Flatten declarations paired with owning repo metadata.
    decl_pairs: list[tuple[dict[str, Any], dict[str, Any]]] = []
    deploy_target_pairs: list[tuple[dict[str, Any], dict[str, Any]]] = []
    matched_decl_indices: set[int] = set()
    repo_matched_cloud_assets: set[str] = set()

    for repo in snaps:
        repo_dict = dict(repo)
        for key in ("iac_declarations", "compute_iac_declarations"):
            for decl in repo_dict.get(key) or []:
                if isinstance(decl, dict):
                    decl_pairs.append((decl, repo_dict))
        for dt in repo_dict.get("deploy_targets") or []:
            if isinstance(dt, dict):
                deploy_target_pairs.append((dt, repo_dict))

    workloads_by_rid: dict[str, str] = {}
    asset_id_map: dict[str, str] = {}
    for w in workloads:
        aid = str(asset_id_fn(w))
        asset_id_map[w.id] = aid
        rid = str(getattr(w, "resource_id", "") or "").strip().lower()
        if rid:
            workloads_by_rid[rid] = aid

    # Pass 1: match primary workloads (deferring INHERITED_CHILD to Pass 2 so parent matches exist).
    deferred_children: list[tuple[DiscoveredWorkload, str, str]] = []

    for w in workloads:
        aid = asset_id_map[w.id]
        cloud = _workload_cloud(w)
        cov = cov_map.get(cloud) or SCMCoverageScope(cloud=cloud, coverage_level="NONE")
        tags = _norm_tags(w)
        w_scopes, w_region = _extract_scope_and_region(str(getattr(w, "resource_id", "") or ""), str(getattr(w, "location", "") or ""), cloud)
        target_type = _canonicalize_resource_type(str(getattr(w, "resource_type", "") or ""), cloud=cloud)
        target_name = str(getattr(w, "name", "") or "").strip()
        target_rid = str(getattr(w, "resource_id", "") or "").strip().lower()
        created_by = str(created_hints.get(aid) or "")
        mcp_sha = _extract_runtime_mcp_sha256(w)

        special_kind, parent_aid = classify_provider_managed_or_child(w, workloads_by_rid)
        if special_kind == "INHERITED_CHILD" and parent_aid:
            deferred_children.append((w, aid, parent_aid))
            continue

        # Tier-3 consumer edges (never ownership)
        consumer_refs: list[dict[str, Any]] = []
        for repo in snaps:
            if _repo_sdk_consumes_workload(w, repo):
                consumer_refs.append({
                    "repo": str(repo.get("full_name") or ""),
                    "relation": "CONSUMED_BY",
                    "ai_sdks": list(repo.get("ai_sdks") or []),
                })

        if special_kind == "PROVIDER_MANAGED_IMPLICIT":
            pos, pos_reasons = has_positive_shadow_signal(w, created_by_hint=created_by)
            result.outcomes_by_asset[aid] = AssetMatchOutcome(
                asset_id=aid,
                workload_id=w.id,
                reconciliation_state="PROVIDER_MANAGED_IMPLICIT",
                match_tier=None,
                match_confidence=1.0,
                coverage_level=cov.coverage_level,
                iac_matched=False,
                iac_source="",
                has_positive_shadow=pos,
                positive_shadow_reasons=pos_reasons,
                consumer_refs=consumer_refs,
                mcp_manifest_sha256=mcp_sha,
                explanation={
                    "tier": None,
                    "confidence": 1.0,
                    "coverage_level": cov.coverage_level,
                    "reconciliation_state": "PROVIDER_MANAGED_IMPLICIT",
                    "matched_signals": ["provider_managed_default"],
                    "missing_signals": [],
                    "disqualifiers": [],
                    "source_refs": [],
                    "consumer_refs": consumer_refs,
                },
            )
            continue

        # Check declared customer register match, but DO NOT skip IaC lookup — true hybrid fusion
        # lets declared-approved assets keep IaC provenance and drift detection.
        declared_entry = declared.get(aid)
        if declared_entry is not None:
            pass

        tier1_hits: list[tuple[int, dict[str, Any], dict[str, Any], list[str], float]] = []
        tier2_hits: list[tuple[int, dict[str, Any], dict[str, Any], list[str], float]] = []
        tier3_hints: list[str] = []
        disqualifiers: list[str] = []
        untrusted_hit = False

        cfn_logical = tags.get("aws:cloudformation:logical-id", "")
        yor_trace = tags.get("yor_trace", "")
        git_repo_tag = tags.get("git_repo", "").lower()
        git_file_tag = tags.get("git_file", "").lower()

        is_k8s_target = target_type.startswith("kubernetes/")
        is_azure = cloud == "azure"
        t_name_cmp = target_name.lower() if is_azure else target_name
        t_leaf_cmp = t_name_cmp.rsplit("/", 1)[-1] if is_azure and "/" in t_name_cmp else t_name_cmp

        for idx, (decl, repo) in enumerate(decl_pairs):
            d_cloud = str(decl.get("cloud") or "").strip().lower()
            if not (d_cloud == cloud or (d_cloud == "kubernetes" and is_k8s_target and cloud in _K8S_HOSTED_CLOUDS)):
                continue
            d_type = _canonicalize_resource_type(str(decl.get("canonical_resource_type") or ""), cloud=d_cloud)
            if not _types_match(target_type, d_type, cloud=cloud):
                continue

            dq = _scope_disqualified(w_scopes, w_region, decl)
            if dq:
                disqualifiers.append(dq)
                continue

            signals: list[str] = []
            tier = 0
            conf = 0.0

            d_rid = str(decl.get("resource_id_hint") or "").strip().lower()
            d_logical = str(decl.get("logical_id") or "").strip()
            d_tags = decl.get("tags") if isinstance(decl.get("tags"), dict) else {}
            d_yor = str(d_tags.get("yor_trace") or "").strip().lower()
            d_repo_name = str(repo.get("full_name") or "").strip().lower()
            d_file = str(decl.get("file_path") or "").strip().lower()

            if target_rid and d_rid and d_rid == target_rid:
                signals.append("resource_id_exact")
                tier, conf = 1, 0.99
            elif cfn_logical and d_logical and cfn_logical == d_logical:
                signals.append(f"cfn_logical_id:{cfn_logical}")
                tier, conf = 1, 0.95
            elif yor_trace and d_yor and yor_trace.lower() == d_yor:
                signals.append(f"yor_trace:{yor_trace}")
                tier, conf = 1, 0.95
            elif git_repo_tag and git_repo_tag == d_repo_name and git_file_tag and git_file_tag == d_file:
                signals.append(f"git_provenance:{d_repo_name}:{d_file}")
                tier, conf = 1, 0.93
            else:
                d_name = str(decl.get("name") or "").strip()
                d_name_cmp = d_name.lower() if is_azure else d_name
                d_leaf_cmp = d_name_cmp.rsplit("/", 1)[-1] if is_azure and "/" in d_name_cmp else d_name_cmp
                if decl.get("resolved") is True and d_name:
                    if d_name_cmp == t_name_cmp or (is_azure and d_leaf_cmp == t_leaf_cmp and ("/" in t_name_cmp or "/" in d_name_cmp)):
                        signals.append("iac_static_exact_name")
                        tier, conf = 2, 0.82
                if tier == 0:
                    pattern = str(decl.get("name_pattern") or "")
                    if pattern:
                        flags = re.IGNORECASE if is_azure else 0
                        try:
                            if re.fullmatch(pattern, target_name, flags):
                                signals.append("iac_name_pattern")
                                tier, conf = 2, 0.72
                        except re.error:
                            pass
                if tier == 0 and d_name and target_name:
                    ratio = SequenceMatcher(None, d_name.lower(), target_name.lower()).ratio()
                    if ratio >= 0.85:
                        tier3_hints.append(f"fuzzy_candidate:{d_name}:{ratio:.2f}")

            if tier == 0:
                continue

            # Hard disqualifier: untrusted Git ref caps at Tier 3 (never proposes approved).
            if _repo_is_untrusted(repo):
                untrusted_hit = True
                disqualifiers.append(f"untrusted_git_origin:{repo.get('full_name') or 'unknown'}")
                tier3_hints.append("unreviewed_code_origin")
                continue

            if tier == 1:
                tier1_hits.append((idx, decl, repo, signals, conf))
            else:
                tier2_hits.append((idx, decl, repo, signals, conf))

        # CI/CD deploy target match (Tier 2 structural) if no IaC Tier-1 hit
        deploy_hits: list[tuple[dict[str, Any], dict[str, Any], list[str], float]] = []
        if not tier1_hits:
            for dt, repo in deploy_target_pairs:
                if _repo_is_untrusted(repo):
                    continue
                dt_cloud = str(dt.get("cloud") or "").lower()
                if dt_cloud not in {cloud, "multi"}:
                    continue
                if dt.get("kind") == "oidc_role":
                    dt_scope = str(dt.get("scope_hint") or "").lower()
                    if created_by and dt_scope and dt_scope in w_scopes and str(dt.get("target_name") or "").lower() in created_by.lower():
                        tier1_hits.append((-1, {"file_path": dt.get("pipeline_file", ""), "line": dt.get("line"), "iac_format": "cicd_oidc", "commit_sha": repo.get("commit_sha", "")}, repo, ["cicd_oidc_principal"], 0.92))
                    continue
                dt_name = str(dt.get("target_name") or "").strip()
                if not dt_name or dt_name.lower() != target_name.lower():
                    continue
                dt_region = str(dt.get("region") or "").lower()
                dt_scope = str(dt.get("scope_hint") or "").lower()
                if w_region and dt_region and w_region != dt_region:
                    disqualifiers.append(f"cicd_region_mismatch:{w_region}!={dt_region}")
                    continue
                if w_scopes and dt_scope and dt_scope not in w_scopes:
                    disqualifiers.append(f"cicd_scope_mismatch:{dt_scope}")
                    continue
                deploy_hits.append((dt, repo, [f"cicd_deploy_target:{dt.get('kind')}"], 0.78))

        # Check runtime MCP reconciliation against repo manifests
        if not mcp_sha:
            for repo in snaps:
                for msrv in repo.get("mcp_servers") or []:
                    if isinstance(msrv, dict) and str(msrv.get("name") or "").lower() == target_name.lower():
                        mcp_sha = str(msrv.get("manifest_sha256") or "")
                        break

        chosen_hits = tier1_hits if tier1_hits else tier2_hits
        if len(chosen_hits) > 1:
            # Check if hits come from distinct repos with equal tier -> ambiguity conflict!
            distinct_repos = {str(h[2].get("full_name") or "") for h in chosen_hits}
            if len(distinct_repos) > 1:
                candidates = [
                    {
                        "repo": str(h[2].get("full_name") or ""),
                        "file_path": str(h[1].get("file_path") or ""),
                        "line": h[1].get("line"),
                        "signals": h[3],
                        "confidence": h[4],
                    }
                    for h in chosen_hits
                ]
                result.duplicate_conflicts.append({
                    "asset_id": aid,
                    "name": target_name,
                    "cloud": cloud,
                    "candidates": candidates,
                })
                result.outcomes_by_asset[aid] = AssetMatchOutcome(
                    asset_id=aid,
                    workload_id=w.id,
                    reconciliation_state="UNATTRIBUTED_COVERAGE_GAP",
                    match_tier=3,
                    match_confidence=0.45,
                    coverage_level=cov.coverage_level,
                    iac_matched=False,
                    iac_source="",
                    duplicate_conflict=True,
                    conflict_candidates=candidates,
                    consumer_refs=consumer_refs,
                    mcp_manifest_sha256=mcp_sha,
                    explanation={
                        "tier": 3,
                        "confidence": 0.45,
                        "coverage_level": cov.coverage_level,
                        "reconciliation_state": "DUPLICATE_CONFLICT",
                        "matched_signals": [],
                        "missing_signals": ["unique_owner_repo"],
                        "disqualifiers": ["duplicate_equal_tier_conflict", *disqualifiers],
                        "source_refs": [_source_ref(h[1], h[2]) for h in chosen_hits],
                        "consumer_refs": consumer_refs,
                    },
                )
                continue

        if chosen_hits:
            d_idx, decl, repo, signals, conf = chosen_hits[0]
            if d_idx >= 0:
                matched_decl_indices.add(d_idx)
            repo_matched_cloud_assets.add(str(repo.get("full_name") or ""))
            tier_num = 1 if tier1_hits else 2
            iac_src = _format_decl_source(decl)
            drift_items = evaluate_iac_drift(w, decl) if d_idx >= 0 else []
            if declared_entry is not None:
                decl_sig = f"declared_entry:{declared_entry.get('entry_id') or declared_entry.get('name') or 'matched'}"
                result.outcomes_by_asset[aid] = AssetMatchOutcome(
                    asset_id=aid,
                    workload_id=w.id,
                    reconciliation_state="MATCHED_DECLARED",
                    match_tier=1,
                    match_confidence=max(0.95, conf),
                    coverage_level=cov.coverage_level,
                    iac_matched=(d_idx >= 0),
                    iac_source=iac_src,
                    matched_declaration=decl,
                    matched_repo=repo,
                    consumer_refs=consumer_refs,
                    mcp_manifest_sha256=mcp_sha,
                    owner_hint=str(declared_entry.get("owner") or decl.get("owner_hint") or ""),
                    team_hint=str(declared_entry.get("team") or decl.get("team_hint") or ""),
                    iac_drift=drift_items,
                    explanation={
                        "tier": 1,
                        "confidence": max(0.95, conf),
                        "coverage_level": cov.coverage_level,
                        "reconciliation_state": "MATCHED_DECLARED",
                        "matched_signals": [decl_sig, *signals],
                        "missing_signals": [],
                        "disqualifiers": disqualifiers,
                        "source_refs": [_source_ref(decl, repo)],
                        "consumer_refs": consumer_refs,
                    },
                )
                continue
            recon_state: ReconciliationState = (
                "MATCHED_ENGINEERED_DETERMINISTIC" if tier_num == 1 else "MATCHED_ENGINEERED_STRUCTURAL"
            )
            result.outcomes_by_asset[aid] = AssetMatchOutcome(
                asset_id=aid,
                workload_id=w.id,
                reconciliation_state=recon_state,
                match_tier=tier_num,
                match_confidence=conf,
                coverage_level=cov.coverage_level,
                iac_matched=(d_idx >= 0),
                iac_source=iac_src,
                matched_declaration=decl,
                matched_repo=repo,
                consumer_refs=consumer_refs,
                mcp_manifest_sha256=mcp_sha,
                owner_hint=str(decl.get("owner_hint") or ""),
                team_hint=str(decl.get("team_hint") or ""),
                iac_drift=drift_items,
                explanation={
                    "tier": tier_num,
                    "confidence": conf,
                    "coverage_level": cov.coverage_level,
                    "reconciliation_state": recon_state,
                    "matched_signals": signals,
                    "missing_signals": [] if tier_num == 1 else ["deterministic_id_or_provenance_tag"],
                    "disqualifiers": disqualifiers,
                    "source_refs": [_source_ref(decl, repo)],
                    "consumer_refs": consumer_refs,
                },
            )
            continue

        if declared_entry is not None:
            decl_sig = f"declared_entry:{declared_entry.get('entry_id') or declared_entry.get('name') or 'matched'}"
            result.outcomes_by_asset[aid] = AssetMatchOutcome(
                asset_id=aid,
                workload_id=w.id,
                reconciliation_state="MATCHED_DECLARED",
                match_tier=1,
                match_confidence=0.95,
                coverage_level=cov.coverage_level,
                iac_matched=False,
                iac_source="",
                owner_hint=str(declared_entry.get("owner") or ""),
                team_hint=str(declared_entry.get("team") or ""),
                consumer_refs=consumer_refs,
                mcp_manifest_sha256=mcp_sha,
                explanation={
                    "tier": 1,
                    "confidence": 0.95,
                    "coverage_level": cov.coverage_level,
                    "reconciliation_state": "MATCHED_DECLARED",
                    "matched_signals": [decl_sig],
                    "missing_signals": ["matching_iac_or_cicd_declaration"],
                    "disqualifiers": disqualifiers,
                    "source_refs": [],
                    "consumer_refs": consumer_refs,
                },
            )
            continue

        if deploy_hits:
            dt, repo, signals, conf = deploy_hits[0]
            repo_matched_cloud_assets.add(str(repo.get("full_name") or ""))
            pseudo_decl = {
                "file_path": dt.get("pipeline_file", ""),
                "line": dt.get("line"),
                "iac_format": "cicd_deploy",
                "commit_sha": repo.get("commit_sha", ""),
            }
            result.outcomes_by_asset[aid] = AssetMatchOutcome(
                asset_id=aid,
                workload_id=w.id,
                reconciliation_state="MATCHED_ENGINEERED_STRUCTURAL",
                match_tier=2,
                match_confidence=conf,
                coverage_level=cov.coverage_level,
                iac_matched=False,
                iac_source=_format_decl_source(pseudo_decl),
                matched_declaration=pseudo_decl,
                matched_repo=repo,
                consumer_refs=consumer_refs,
                mcp_manifest_sha256=mcp_sha,
                explanation={
                    "tier": 2,
                    "confidence": conf,
                    "coverage_level": cov.coverage_level,
                    "reconciliation_state": "MATCHED_ENGINEERED_STRUCTURAL",
                    "matched_signals": signals,
                    "missing_signals": ["iac_resource_declaration"],
                    "disqualifiers": disqualifiers,
                    "source_refs": [_source_ref(pseudo_decl, repo)],
                    "consumer_refs": consumer_refs,
                },
            )
            continue

        # Unmatched cloud asset: apply symmetric SCM coverage guard!
        if tags.get("managed_by", "").lower() == "terraform":
            tier3_hints.append("claimed_iac_unverified")
        pos, pos_reasons = has_positive_shadow_signal(
            w,
            untrusted_origin=untrusted_hit,
            created_by_hint=created_by,
        )
        recon_unmatched: ReconciliationState = (
            "UNMATCHED_SHADOW" if (cov.coverage_level == "COMPLETE" or pos) else "UNATTRIBUTED_COVERAGE_GAP"
        )
        missing = ["matching_iac_or_cicd_declaration"]
        if cov.coverage_level != "COMPLETE":
            missing.append(f"scm_coverage_{cov.coverage_level.lower()}")
        result.outcomes_by_asset[aid] = AssetMatchOutcome(
            asset_id=aid,
            workload_id=w.id,
            reconciliation_state=recon_unmatched,
            match_tier=3 if tier3_hints else None,
            match_confidence=0.35 if tier3_hints else 0.0,
            coverage_level=cov.coverage_level,
            iac_matched=False,
            iac_source="",
            has_positive_shadow=pos,
            positive_shadow_reasons=pos_reasons,
            untrusted_origin=untrusted_hit,
            consumer_refs=consumer_refs,
            mcp_manifest_sha256=mcp_sha,
            explanation={
                "tier": 3 if tier3_hints else None,
                "confidence": 0.35 if tier3_hints else 0.0,
                "coverage_level": cov.coverage_level,
                "reconciliation_state": recon_unmatched,
                "matched_signals": tier3_hints,
                "missing_signals": missing,
                "disqualifiers": disqualifiers,
                "source_refs": [],
                "consumer_refs": consumer_refs,
                "has_positive_shadow": pos,
                "positive_shadow_reasons": list(pos_reasons),
            },
        )

    # Pass 2: resolve INHERITED_CHILD workloads from their parent's outcome.
    for w, aid, parent_aid in deferred_children:
        cloud = _workload_cloud(w)
        cov = cov_map.get(cloud) or SCMCoverageScope(cloud=cloud, coverage_level="NONE")
        parent_out = result.outcomes_by_asset.get(parent_aid)
        if parent_out is not None and parent_out.reconciliation_state in {
            "MATCHED_DECLARED",
            "MATCHED_ENGINEERED_DETERMINISTIC",
            "MATCHED_ENGINEERED_STRUCTURAL",
        }:
            result.outcomes_by_asset[aid] = AssetMatchOutcome(
                asset_id=aid,
                workload_id=w.id,
                reconciliation_state="INHERITED_CHILD",
                match_tier=2,
                match_confidence=max(0.7, parent_out.match_confidence - 0.05),
                coverage_level=cov.coverage_level,
                iac_matched=parent_out.iac_matched,
                iac_source=parent_out.iac_source,
                parent_asset_id=parent_aid,
                owner_hint=parent_out.owner_hint,
                team_hint=parent_out.team_hint,
                explanation={
                    "tier": 2,
                    "confidence": max(0.7, parent_out.match_confidence - 0.05),
                    "coverage_level": cov.coverage_level,
                    "reconciliation_state": "INHERITED_CHILD",
                    "matched_signals": [f"inherited_from_parent:{parent_aid}"],
                    "missing_signals": [],
                    "disqualifiers": [],
                    "source_refs": list(parent_out.explanation.get("source_refs") or []),
                    "consumer_refs": [],
                },
            )
        else:
            pos, pos_reasons = has_positive_shadow_signal(w)
            recon_unmatched = "UNMATCHED_SHADOW" if (cov.coverage_level == "COMPLETE" or pos) else "UNATTRIBUTED_COVERAGE_GAP"
            result.outcomes_by_asset[aid] = AssetMatchOutcome(
                asset_id=aid,
                workload_id=w.id,
                reconciliation_state=recon_unmatched,
                match_tier=None,
                match_confidence=0.0,
                coverage_level=cov.coverage_level,
                iac_matched=False,
                iac_source="",
                parent_asset_id=parent_aid,
                has_positive_shadow=pos,
                positive_shadow_reasons=pos_reasons,
                explanation={
                    "tier": None,
                    "confidence": 0.0,
                    "coverage_level": cov.coverage_level,
                    "reconciliation_state": recon_unmatched,
                    "matched_signals": [],
                    "missing_signals": [f"unattributed_parent:{parent_aid}"],
                    "disqualifiers": [],
                    "source_refs": [],
                    "consumer_refs": [],
                    "has_positive_shadow": pos,
                    "positive_shadow_reasons": list(pos_reasons),
                },
            )

    # Non-cloud bucket 1: DECLARED_NOT_DEPLOYED (IaC declarations matching no live cloud asset)
    for idx, (decl, repo) in enumerate(decl_pairs):
        if idx in matched_decl_indices:
            continue
        if _repo_is_untrusted(repo):
            continue
        if not decl.get("resolved") and not decl.get("name"):
            continue
        result.declared_not_deployed.append({
            "kind": "PLANNED_IN_IAC" if decl.get("iac_format") != "terraform_plan" else "STATE_GHOST",
            "cloud": str(decl.get("cloud") or ""),
            "canonical_resource_type": str(decl.get("canonical_resource_type") or ""),
            "name": str(decl.get("name") or ""),
            "repo": str(repo.get("full_name") or ""),
            "file_path": str(decl.get("file_path") or ""),
            "line": decl.get("line"),
            "commit_sha": str(decl.get("commit_sha") or repo.get("commit_sha") or ""),
        })

    # Non-cloud bucket 2: EXTERNAL_SAAS_CODE_ONLY (inverse shadow)
    for repo in snaps:
        ext_refs = [r for r in (repo.get("external_ai_refs") or []) if isinstance(r, dict)]
        if not ext_refs:
            continue
        full_name = str(repo.get("full_name") or "")
        if full_name in repo_matched_cloud_assets:
            continue
        result.external_saas_code_only.append({
            "repo": full_name,
            "provider": str(repo.get("provider") or ""),
            "default_branch": str(repo.get("default_branch") or "main"),
            "commit_sha": str(repo.get("commit_sha") or ""),
            "external_ai_refs": ext_refs,
            "ai_sdks": list(repo.get("ai_sdks") or []),
            "mcp_servers": list(repo.get("mcp_servers") or []),
        })

    return result
