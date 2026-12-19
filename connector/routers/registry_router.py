"""Modular FastAPI router for Unified AI Registry APIs (`/api/registry/*`).

Uses dependency hooks configured via `configure_registry_router(...)` so this module
never imports `main` and stays testable in isolation. Static routes are declared
before `{asset_id:path}` routes so ARM/GCP resource IDs containing `/` resolve cleanly.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable

from fastapi import APIRouter, Body, Header, HTTPException, Query, Request
from pydantic import BaseModel, Field

try:
    from redactor import redact_sensitive_text
    from registry_store import (
        AIRegistryStore,
        AmbiguousWorkloadError,
        RegistryTriageRequest,
        SoDViolationError,
    )
except ImportError:  # pragma: no cover
    from ..redactor import redact_sensitive_text
    from ..registry_store import (
        AIRegistryStore,
        AmbiguousWorkloadError,
        RegistryTriageRequest,
        SoDViolationError,
    )

router = APIRouter(prefix="/api/registry", tags=["registry"])


@dataclass
class RegistryRouterHooks:
    is_demo_mode: Callable[[], bool]
    load_or_scan: Callable[[], Any]
    get_registry_store: Callable[..., AIRegistryStore]
    build_context_with_reconciliation: Callable[..., tuple[Any, dict[str, Any]]]
    summarize_records: Callable[[list[Any]], dict[str, int]]
    cached_iac_declarations: Callable[..., list[dict[str, Any]] | None]
    require_admin_token: Callable[..., None]
    require_triage_auth: Callable[..., None]
    record_workflow_triage: Callable[..., None]
    bump_revision_and_invalidate: Callable[[], None]
    utc_now: Callable[[], datetime] = lambda: datetime.now(timezone.utc)


_hooks: RegistryRouterHooks | None = None


def configure_registry_router(hooks: RegistryRouterHooks) -> None:
    """Wire runtime dependencies into the registry router without importing `main`."""
    global _hooks
    _hooks = hooks


def _require_hooks() -> RegistryRouterHooks:
    if _hooks is None:
        raise RuntimeError("registry_router has not been configured via configure_registry_router()")
    return _hooks


def _redact_obj(val: Any) -> Any:
    if isinstance(val, str):
        cleaned, _ = redact_sensitive_text(val)
        return cleaned
    if isinstance(val, list):
        return [_redact_obj(v) for v in val]
    if isinstance(val, dict):
        return {str(k): _redact_obj(v) for k, v in val.items()}
    return val


def _require_live_mode(hooks: RegistryRouterHooks) -> None:
    if hooks.is_demo_mode():
        raise HTTPException(
            status_code=409,
            detail="Registry authority and bulk mutations are unavailable in demo mode.",
        )


class BulkApproveRequest(BaseModel):
    asset_ids: list[str] = Field(default_factory=list)
    actor: str = "security-reviewer"
    notes: str = ""


class StakeholdersUpdateRequest(BaseModel):
    enforcement_mode: str = "advisory"
    stakeholders: list[dict[str, Any]] = Field(default_factory=list)


class ApprovalPoliciesUpdateRequest(BaseModel):
    policies: list[dict[str, Any]] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Static routes (MUST be declared before /{asset_id:path} routes)
# ---------------------------------------------------------------------------


@router.get("/unified")
def get_unified_registry() -> dict[str, Any]:
    """Return unified AI Registry across cloud discovery, declared registers, and SCM/IaC/CI-CD."""
    hooks = _require_hooks()
    demo = hooks.is_demo_mode()
    summary = hooks.load_or_scan()
    (_drift, records, _assets, _passports), recon = hooks.build_context_with_reconciliation(summary, demo=demo)
    store = hooks.get_registry_store(demo=demo)
    items = [_redact_obj(r.model_dump()) for r in records]
    return {
        "items": items,
        "summary": hooks.summarize_records(records),
        "scm_coverage": recon.get("scm_coverage") or {},
        "declared_not_deployed": _redact_obj(recon.get("declared_not_deployed") or []),
        "external_saas_code_only": _redact_obj(recon.get("external_saas_code_only") or []),
        "duplicate_conflicts": _redact_obj(recon.get("duplicate_conflicts") or []),
        "enforcement_mode": store.get_enforcement_mode(),
        "has_imports": bool(recon.get("has_imports")),
    }


@router.post("/bulk-approve")
def bulk_approve_registry_assets(
    req: BulkApproveRequest,
    request: Request,
    x_registry_admin_token: str | None = Header(default=None),
) -> dict[str, Any]:
    """Bulk-approve eligible Tier-1 (>=0.90) low/medium-risk assets only."""
    hooks = _require_hooks()
    _require_live_mode(hooks)
    hooks.require_triage_auth(request, x_registry_admin_token, demo=False)
    summary = hooks.load_or_scan()
    hooks.build_context_with_reconciliation(summary, demo=False)
    store = hooks.get_registry_store(demo=False)
    result = store.bulk_approve(
        req.asset_ids,
        summary,
        actor=req.actor.strip() or "security-reviewer",
        notes=req.notes.strip(),
        reference_now=hooks.utc_now(),
    )
    hooks.bump_revision_and_invalidate()
    return result


@router.get("/stakeholders")
def get_registry_stakeholders() -> dict[str, Any]:
    hooks = _require_hooks()
    store = hooks.get_registry_store(demo=hooks.is_demo_mode())
    return {
        "enforcement_mode": store.get_enforcement_mode(),
        "stakeholders": store.list_stakeholders(),
    }


@router.put("/stakeholders")
def put_registry_stakeholders(
    req: StakeholdersUpdateRequest,
    x_registry_admin_token: str | None = Header(default=None),
) -> dict[str, Any]:
    hooks = _require_hooks()
    _require_live_mode(hooks)
    hooks.require_admin_token(x_registry_admin_token, demo=False)
    store = hooks.get_registry_store(demo=False)
    try:
        mode = store.set_enforcement_mode(req.enforcement_mode)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    stakeholders = store.replace_stakeholders(req.stakeholders)
    store.append_audit_event(
        actor="registry-admin",
        asset_id="",
        event_type="stakeholders_updated",
        detail={"enforcement_mode": mode, "count": len(stakeholders)},
        reference_now=hooks.utc_now(),
    )
    hooks.bump_revision_and_invalidate()
    return {"enforcement_mode": mode, "stakeholders": stakeholders}


@router.get("/approval-policies")
def get_registry_approval_policies() -> dict[str, Any]:
    hooks = _require_hooks()
    store = hooks.get_registry_store(demo=hooks.is_demo_mode())
    return {"policies": store.list_approval_policies()}


@router.put("/approval-policies")
def put_registry_approval_policies(
    req: ApprovalPoliciesUpdateRequest,
    x_registry_admin_token: str | None = Header(default=None),
) -> dict[str, Any]:
    hooks = _require_hooks()
    _require_live_mode(hooks)
    hooks.require_admin_token(x_registry_admin_token, demo=False)
    store = hooks.get_registry_store(demo=False)
    policies = store.replace_approval_policies(req.policies)
    store.append_audit_event(
        actor="registry-admin",
        asset_id="",
        event_type="approval_policies_updated",
        detail={"count": len(policies)},
        reference_now=hooks.utc_now(),
    )
    hooks.bump_revision_and_invalidate()
    return {"policies": policies}


@router.get("/audit")
def get_registry_audit(
    asset_id: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
) -> dict[str, Any]:
    hooks = _require_hooks()
    store = hooks.get_registry_store(demo=hooks.is_demo_mode())
    events = store.list_audit_events(asset_id=asset_id, limit=limit)
    return {"events": _redact_obj(events)}


# ---------------------------------------------------------------------------
# Dynamic path routes (supports ARM/GCP resource IDs containing `/`)
# ---------------------------------------------------------------------------


@router.get("/{asset_id:path}/explanation")
def get_registry_asset_explanation(asset_id: str) -> dict[str, Any]:
    """Return structured reconciliation provenance, pinned baseline, drift, and audit trail."""
    hooks = _require_hooks()
    demo = hooks.is_demo_mode()
    summary = hooks.load_or_scan()
    hooks.build_context_with_reconciliation(summary, demo=demo)
    store = hooks.get_registry_store(demo=demo)
    rec = store.get_record(asset_id, reference_now=hooks.utc_now())
    if rec is None:
        raise HTTPException(status_code=404, detail=f"Asset '{asset_id}' not found")
    recent_audit = store.list_audit_events(asset_id=rec.asset_id, limit=25)
    return _redact_obj(
        {
            "asset_id": rec.asset_id,
            "workload_id": rec.workload_id,
            "name": rec.name,
            "governance_state": rec.governance_state,
            "reconciliation_state": rec.reconciliation_state,
            "integrity_drift_state": rec.integrity_drift_state,
            "match_tier": rec.match_tier,
            "match_confidence": rec.match_confidence,
            "coverage_level": rec.coverage_level,
            "approval_basis": rec.approval_basis,
            "approval_ref": rec.approval_ref,
            "approver": rec.approver,
            "explanation": rec.reconciliation_explanation,
            "approved_baseline": rec.approved_baseline,
            "change_pending_flag": rec.change_pending_flag,
            "change_pending_reasons": rec.change_pending_reasons,
            "waiver_expires_at": rec.waiver_expires_at,
            "ticket_ref": rec.ticket_ref,
            "recent_audit": recent_audit,
        }
    )


@router.post("/{asset_id:path}/triage")
def triage_registry_asset(
    asset_id: str,
    req: RegistryTriageRequest,
    request: Request,
    x_registry_admin_token: str | None = Header(default=None),
) -> dict[str, Any]:
    """Apply triage decision to a bare workload ID or full path-style cloud `asset_id`."""
    hooks = _require_hooks()
    demo = hooks.is_demo_mode()
    hooks.require_triage_auth(request, x_registry_admin_token, demo=demo)
    summary = hooks.load_or_scan()
    hooks.build_context_with_reconciliation(summary, demo=demo)
    store = hooks.get_registry_store(demo=demo)
    try:
        record = store.apply_triage(
            asset_id,
            req,
            summary,
            reference_now=hooks.utc_now(),
            extra_declarations=hooks.cached_iac_declarations(demo=demo),
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except (AmbiguousWorkloadError, SoDViolationError) as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    hooks.record_workflow_triage(summary, asset_id, req.action, req.actor, req.notes)
    hooks.bump_revision_and_invalidate()
    return _redact_obj(record.model_dump())
