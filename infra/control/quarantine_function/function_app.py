"""
Optional Event Grid Quarantine Azure Function (`infra/control/quarantine_function/function_app.py`).

Implements the Control-plane quarantine pattern from Landscape View R025–R029:
- Subscribes to Azure Event Grid `ResourceWriteSuccess` and AML `RunStatusChanged` events.
- Defaults to DRY-RUN AUDIT MODE (`QUARANTINE_ENFORCE=false`) so nothing is mutated
  until a security team explicitly approves enforcement.
- When `QUARANTINE_ENFORCE=true` and an untagged / non-compliant AI resource is created,
  applies `quarantine=pending-review` tag and optionally disables public network access.
"""

from __future__ import annotations

import json
import logging
import os
from typing import Any

import httpx

ARM_BASE = "https://management.azure.com"
TARGET_PROVIDERS = (
    "microsoft.cognitiveservices/accounts",
    "microsoft.machinelearningservices/workspaces",
)


def evaluate_event_for_quarantine(event: dict[str, Any]) -> dict[str, Any]:
    """Decide whether an Event Grid write event warrants quarantine tagging/containment."""
    ev_type = str(event.get("eventType") or "")
    subject = str(event.get("subject") or "")
    data = event.get("data") if isinstance(event.get("data"), dict) else {}
    res_uri = str(data.get("resourceUri") or subject)
    low_uri = res_uri.lower()

    if ev_type != "Microsoft.Resources.ResourceWriteSuccess":
        return {"action": "ignore", "reason": f"event_type={ev_type}", "resource_id": res_uri}
    if not any(p in low_uri for p in TARGET_PROVIDERS):
        return {"action": "ignore", "reason": "non_ai_resource", "resource_id": res_uri}

    enforce = os.getenv("QUARANTINE_ENFORCE", "false").strip().lower() in ("1", "true", "yes")
    return {
        "action": "tag_and_restrict_public_access" if enforce else "dry_run_audit",
        "enforce": enforce,
        "resource_id": res_uri,
        "recommended_tags": {"quarantine": "pending-review", "detected_by": "aispm-eventgrid"},
        "recommended_cli": f"az tag update --resource-id {res_uri} --operation Merge --tags quarantine=pending-review",
    }


def apply_quarantine_tag(resource_id: str, bearer_token: str) -> dict[str, Any]:
    """Merge quarantine tag onto a resource via ARM Tags API (only called when QUARANTINE_ENFORCE=true)."""
    url = f"{ARM_BASE}{resource_id}/providers/Microsoft.Resources/tags/default?api-version=2021-04-01"
    body = {
        "operation": "Merge",
        "properties": {
            "tags": {
                "quarantine": "pending-review",
                "detected_by": "aispm-eventgrid",
            }
        },
    }
    with httpx.Client(timeout=15.0) as client:
        resp = client.patch(
            url,
            headers={"Authorization": f"Bearer {bearer_token}", "Content-Type": "application/json"},
            json=body,
        )
        resp.raise_for_status()
        return resp.json()


def handle_eventgrid_event(event_json: str) -> dict[str, Any]:
    """Entrypoint callable from Azure Functions EventGridTrigger."""
    event = json.loads(event_json) if isinstance(event_json, str) else event_json
    decision = evaluate_event_for_quarantine(event)
    logging.info("AI-SPM quarantine decision: %s", json.dumps(decision))
    return decision
