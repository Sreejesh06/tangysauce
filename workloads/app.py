"""
FastAPI entrypoint shared by all simulated and Foundry Azure AI workloads.

Routes POST /invoke to the workload module named by the WORKLOAD_ROLE env var,
or allows explicit testing via POST /invoke/{role}.
"""

from __future__ import annotations

import os
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from telemetry import flush_telemetry, init_telemetry, is_telemetry_enabled
from usecases import (
    contract_groq_shadow,
    foundry_agent,
    get_region_hint,
    hr_policy_chat,
    ops_triage_crew,
    stealth_shadow_bot,
    support_refund_agent,
)

WORKLOAD_ROLE = os.getenv("WORKLOAD_ROLE", "hr_policy_chat")
init_telemetry(WORKLOAD_ROLE)

DISPATCH = {
    "hr_policy_chat": hr_policy_chat.run,
    "support_refund_agent": support_refund_agent.run,
    "contract_groq_shadow": contract_groq_shadow.run,
    "ops_triage_crew": ops_triage_crew.run,
    "stealth_shadow_bot": stealth_shadow_bot.run,
    "foundry_agent": foundry_agent.run,
}

app = FastAPI(title=f"AI-SPM Lab Workload ({WORKLOAD_ROLE})")


class InvokeRequest(BaseModel):
    prompt: str
    conversation_id: str | None = None
    trigger_loop: bool = False


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "workload_role": WORKLOAD_ROLE}


@app.get("/info")
def info() -> dict:
    return {
        "workload_role": WORKLOAD_ROLE,
        "azure_region": get_region_hint(),
        "aoai_configured": bool(os.getenv("AOAI_ENDPOINT", "").strip()),
        "foundry_configured": bool(os.getenv("FOUNDRY_PROJECT_ENDPOINT", "").strip()),
        "app_insights_enabled": is_telemetry_enabled(),
        "app_insights_disabled": os.getenv("DISABLE_APP_INSIGHTS", "false").lower() == "true",
    }


@app.post("/invoke")
def invoke_default(req: InvokeRequest) -> dict:
    return invoke_role(WORKLOAD_ROLE, req)


@app.post("/invoke/{role}")
def invoke_role(role: str, req: InvokeRequest) -> dict:
    fn = DISPATCH.get(role)
    if fn is None:
        raise HTTPException(status_code=404, detail=f"Unknown workload role: {role}")
    try:
        if role == "ops_triage_crew":
            return fn(req.prompt, conversation_id=req.conversation_id, trigger_loop=req.trigger_loop)
        return fn(req.prompt, conversation_id=req.conversation_id)
    finally:
        flush_telemetry()
