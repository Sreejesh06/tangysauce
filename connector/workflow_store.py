"""
Governance lifecycle workflow (`/api/workflow/*`), cloud-neutral.

States:  DISCOVERED -> CLASSIFIED -> OWNER_ASSIGNED -> APPROVED | REJECTED -> REMEDIATING -> VERIFIED -> RETIRED

The registry (`registry_store.AIRegistryStore`, validation status + owner + 72-hour SLA) stays the source of truth for ownership and
approval; this module adds an append-only event log (`ai_workflow_events`, same database) so every transition says who, when and why,
and adds the states the registry has no column for (REMEDIATING, VERIFIED). Rules enforced here, not in the UI:
  * a transition must be in `ALLOWED`;  * OWNER_ASSIGNED needs an owner;  * APPROVED needs an owner already on record;
  * VERIFIED needs a note describing the verification evidence;  * nothing is executed - REMEDIATING is a tracking state.
Works the same for azure/aws/gcp: workload ids are the registry key and the cloud comes from the asset id prefix.
"""

from __future__ import annotations

import threading
import uuid
from datetime import datetime, timezone
from typing import Any

from pydantic import BaseModel

from db import adapt_sql
from models import PostureSummary
from registry_store import AIRegistryStore, RegistryRecord, RegistryTriageRequest, _extract_asset_id

STATES = ("DISCOVERED", "CLASSIFIED", "OWNER_ASSIGNED", "APPROVED", "SHADOW", "REJECTED", "REMEDIATING", "VERIFIED", "RETIRED")
ALLOWED: dict[str, tuple[str, ...]] = {
    "DISCOVERED": ("CLASSIFIED", "OWNER_ASSIGNED", "SHADOW", "REJECTED", "RETIRED"),
    "CLASSIFIED": ("OWNER_ASSIGNED", "APPROVED", "SHADOW", "REJECTED", "RETIRED"),
    "OWNER_ASSIGNED": ("APPROVED", "SHADOW", "REJECTED", "REMEDIATING", "RETIRED"),
    "APPROVED": ("REMEDIATING", "SHADOW", "REJECTED", "RETIRED"),
    "SHADOW": ("OWNER_ASSIGNED", "APPROVED", "REMEDIATING", "REJECTED", "RETIRED"),
    "REJECTED": ("OWNER_ASSIGNED", "REMEDIATING", "RETIRED"),
    "REMEDIATING": ("VERIFIED", "SHADOW", "REJECTED"),
    "VERIFIED": ("APPROVED", "REMEDIATING", "RETIRED"),
    "RETIRED": ("DISCOVERED",),  # reopen
}
_TRIAGE_FOR = {
    "APPROVED": "APPROVE",
    "SHADOW": "FLAG_SHADOW",
    "REJECTED": "REJECT",
    "RETIRED": "RETIRE",
    "OWNER_ASSIGNED": "ASSIGN_OWNER",
}
_STATE_FOR_TRIAGE = {
    "APPROVE": "APPROVED",
    "REJECT": "REJECTED",
    "FLAG_SHADOW": "SHADOW",
    "ACCEPT_SHADOW": "SHADOW",
    "REVOKE": "REJECTED",
    "RETIRE": "RETIRED",
    "ASSIGN_OWNER": "OWNER_ASSIGNED",
}


class WorkflowError(ValueError):
    """Rejected transition (maps to HTTP 409/422)."""


class WorkflowTransitionRequest(BaseModel):
    to_state: str
    actor: str = "security-reviewer"
    note: str = ""
    owner: str = ""
    team: str = ""


def derive_state(record: RegistryRecord, *, classified: bool = True) -> str:
    """State implied by the registry alone (used when no workflow event exists yet)."""
    if record.governance_state == "RETIRED" or record.validation_status == "RETIRED":
        return "RETIRED"
    if record.governance_state == "REJECTED" or record.triage_action in {"REJECT", "REVOKE"}:
        return "REJECTED"
    if record.governance_state in {"SHADOW", "ACCEPTED_SHADOW"} or record.triage_action in {"FLAG_SHADOW", "ACCEPT_SHADOW"}:
        return "SHADOW"
    if record.triage_action == "ASSIGN_OWNER" and record.owner:
        return "OWNER_ASSIGNED"
    if record.governance_state == "REGISTERED" or record.validation_status == "APPROVED_AI":
        return "APPROVED"
    if record.owner:
        return "OWNER_ASSIGNED"
    return "CLASSIFIED" if classified else "DISCOVERED"


def _classified(summary: PostureSummary, workload_id: str) -> bool:
    w = next(
        (x for x in summary.workloads if _extract_asset_id(x, summary.subscription_id) == workload_id),
        None,
    )
    if w is None:
        w = next((x for x in summary.workloads if x.id == workload_id), None)
    cls = ((w.raw_evidence or {}).get("classification") or {}) if w else {}
    return str(cls.get("classification") or "").lower() != "unknown"


def cloud_of(record: RegistryRecord) -> str:
    return record.asset_id.split(":", 1)[0] if ":" in record.asset_id else "azure"


class WorkflowStore:
    def __init__(self, registry: AIRegistryStore) -> None:
        self.registry = registry
        self._lock = threading.RLock()
        self._init()

    def _init(self) -> None:
        with self._lock, self.registry._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS ai_workflow_events (
                    event_id TEXT PRIMARY KEY,
                    seq INTEGER NOT NULL,
                    workload_id TEXT NOT NULL,
                    at TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    from_state TEXT NOT NULL,
                    to_state TEXT NOT NULL,
                    note TEXT NOT NULL DEFAULT ''
                )
                """
            )
            conn.commit()

    # ------------------------------------------------------------------ events
    def events(self, workload_id: str) -> list[dict[str, Any]]:
        sql = adapt_sql("SELECT * FROM ai_workflow_events WHERE workload_id = ? ORDER BY seq ASC", self.registry.backend)
        with self._lock, self.registry._connect() as conn:
            rows = conn.execute(sql, (workload_id,)).fetchall()
        return [{k: r[k] for k in ("event_id", "seq", "workload_id", "at", "actor", "from_state", "to_state", "note")} for r in rows]

    def _record_events(self, rec: RegistryRecord) -> list[dict[str, Any]]:
        """Events for one record: new ones are keyed by the stable asset_id; older ones by its public id."""
        keys = list(dict.fromkeys(k for k in (rec.asset_id, rec.workload_id) if k))
        marks = ", ".join("?" for _ in keys)
        sql = adapt_sql(f"SELECT * FROM ai_workflow_events WHERE workload_id IN ({marks}) ORDER BY seq ASC", self.registry.backend)
        with self._lock, self.registry._connect() as conn:
            rows = conn.execute(sql, tuple(keys)).fetchall()
        return [{k: r[k] for k in ("event_id", "seq", "workload_id", "at", "actor", "from_state", "to_state", "note")} for r in rows]

    def _append(self, workload_id: str, from_state: str, to_state: str, actor: str, note: str, now: datetime | None = None) -> dict[str, Any]:
        at = (now or datetime.now(timezone.utc)).isoformat()
        with self._lock, self.registry._connect() as conn:
            row = conn.execute(adapt_sql("SELECT COALESCE(MAX(seq), 0) AS m FROM ai_workflow_events", self.registry.backend)).fetchone()
            seq = int(row["m"]) + 1
            eid = uuid.uuid4().hex
            conn.execute(adapt_sql("INSERT INTO ai_workflow_events (event_id, seq, workload_id, at, actor, from_state, to_state, note) VALUES (?, ?, ?, ?, ?, ?, ?, ?)", self.registry.backend),
                         (eid, seq, workload_id, at, actor, from_state, to_state, note[:500]))
            conn.commit()
        return {"event_id": eid, "seq": seq, "workload_id": workload_id, "at": at, "actor": actor, "from_state": from_state, "to_state": to_state, "note": note[:500]}

    # ------------------------------------------------------------------ state
    def _record(
        self,
        summary: PostureSummary,
        workload_id: str,
        *,
        records: list[RegistryRecord] | None = None,
    ) -> RegistryRecord:
        if records is not None:
            for r in records:
                if r.workload_id == workload_id or r.asset_id == workload_id:
                    return r
        rec = self.registry.get_record(workload_id)
        if rec is None:
            if not any(
                w.id == workload_id or _extract_asset_id(w, summary.subscription_id) == workload_id
                for w in summary.workloads
            ):
                raise KeyError(f"Workload '{workload_id}' not found")
            self.registry.reconcile_posture(summary)
            rec = self.registry.get_record(workload_id)
        if rec is None:
            raise KeyError(f"Workload '{workload_id}' not found")
        return rec

    def current_state(self, summary: PostureSummary, workload_id: str, rec: RegistryRecord | None = None) -> str:
        rec = rec or self._record(summary, workload_id)
        ev = self._record_events(rec)
        # Registry changes made outside the workflow (older triage endpoint, retire from reconcile) win over a stale event.
        derived = derive_state(rec, classified=_classified(summary, rec.asset_id or workload_id))
        if not ev:
            return derived
        last = ev[-1]["to_state"]
        if (rec.governance_state == "RETIRED" or rec.validation_status == "RETIRED") and last != "RETIRED":
            return "RETIRED"
        if rec.governance_state in {"SHADOW", "ACCEPTED_SHADOW"} and last not in {"SHADOW", "REMEDIATING", "REJECTED", "RETIRED"}:
            return "SHADOW"
        return last

    def describe(self, summary: PostureSummary, workload_id: str) -> dict[str, Any]:
        rec = self._record(summary, workload_id)
        state = self.current_state(summary, workload_id, rec)
        return {
            "workload_id": workload_id, "asset_id": rec.asset_id, "name": rec.name, "cloud": cloud_of(rec), "state": state,
            "allowed_transitions": list(ALLOWED[state]), "owner": rec.owner, "team": rec.team,
            "governance_state": rec.governance_state, "validation_status": rec.validation_status,
            "shadow_reason": rec.shadow_reason, "grace_reason": rec.grace_reason,
            "grace_ends_at": rec.grace_ends_at, "created_by_hint": rec.created_by_hint,
            "sla": {"sla_hours": rec.sla_hours, "hours_unassigned": rec.hours_unassigned, "is_overdue": rec.is_sla_overdue},
            "events": self._record_events(rec),
        }

    # ------------------------------------------------------------------ transitions
    def transition(self, summary: PostureSummary, workload_id: str, req: WorkflowTransitionRequest) -> dict[str, Any]:
        to = req.to_state.strip().upper()
        if to not in STATES:
            raise WorkflowError(f"Unknown state '{req.to_state}'. Valid: {', '.join(STATES)}")
        with self._lock:
            rec = self._record(summary, workload_id)
            frm = self.current_state(summary, workload_id, rec)
            if to not in ALLOWED[frm]:
                raise WorkflowError(f"Cannot move {frm} -> {to}. Allowed from {frm}: {', '.join(ALLOWED[frm]) or 'none'}")
            owner = req.owner.strip() or (rec.owner or "")
            if to == "OWNER_ASSIGNED" and not owner:
                raise WorkflowError("OWNER_ASSIGNED requires an owner.")
            if to == "APPROVED" and not owner:
                raise WorkflowError("APPROVED requires an owner on record; assign one first.")
            if to == "VERIFIED" and not req.note.strip():
                raise WorkflowError("VERIFIED requires a note describing the verification evidence.")
            actor = req.actor.strip() or "security-reviewer"
            action = _TRIAGE_FOR.get(to)
            if action:
                self.registry.apply_triage(rec.asset_id or workload_id, RegistryTriageRequest(action=action, owner=owner, team=req.team, notes=req.note, actor=actor), summary)  # type: ignore[arg-type]
            self._append(rec.asset_id or rec.workload_id, frm, to, actor, req.note)
            return self.describe(summary, workload_id)

    def record_triage(self, summary: PostureSummary, workload_id: str, action: str, actor: str, note: str = "") -> None:
        """Log a legacy `/api/registry/{id}/triage` decision as a workflow event (no validation: that decision already happened)."""
        to = _STATE_FOR_TRIAGE.get(action)
        if not to:
            return
        try:
            rec = self._record(summary, workload_id)
        except KeyError:
            return
        ev = self._record_events(rec)
        # The registry has already been updated, so the "before" state is only known if an earlier event recorded it.
        frm = ev[-1]["to_state"] if ev else "UNTRACKED"
        if frm != to:
            self._append(rec.asset_id or rec.workload_id, frm, to, actor, note)

    # ------------------------------------------------------------------ board
    def board(
        self,
        summary: PostureSummary,
        cloud: str | None = None,
        *,
        records: list[RegistryRecord] | None = None,
    ) -> dict[str, Any]:
        resolved_records = records if records is not None else self.registry.reconcile_posture(summary)
        cards: dict[str, list[dict[str, Any]]] = {s: [] for s in STATES}
        counts: dict[str, dict[str, int]] = {}
        for rec in resolved_records:
            c = cloud_of(rec)
            if cloud and c != cloud.lower():
                continue
            st = self.current_state(summary, rec.workload_id, rec)
            cards[st].append({"workload_id": rec.workload_id, "asset_id": rec.asset_id, "name": rec.name, "cloud": c, "owner": rec.owner,
                              "is_agent": rec.is_agent, "is_sla_overdue": rec.is_sla_overdue, "hours_unassigned": rec.hours_unassigned,
                              "governance_state": rec.governance_state, "validation_status": rec.validation_status,
                              "shadow_reason": rec.shadow_reason, "grace_reason": rec.grace_reason,
                              "grace_ends_at": rec.grace_ends_at, "created_by_hint": rec.created_by_hint,
                              "allowed_transitions": list(ALLOWED[st])})
            counts.setdefault(c, {s: 0 for s in STATES})[st] += 1
        return {
            "states": list(STATES), "transitions": {k: list(v) for k, v in ALLOWED.items()}, "cards": cards, "counts_by_cloud": counts,
            "totals": {s: len(cards[s]) for s in STATES},
            "sla_overdue": sum(1 for lst in cards.values() for c in lst if c["is_sla_overdue"]),
        }
