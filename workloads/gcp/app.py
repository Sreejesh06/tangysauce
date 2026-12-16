"""
FastAPI entrypoint shared by GCP Cloud Run AI workloads (`run-gemini-support-agent`, `run-shadow-groq-bot`).
"""

from __future__ import annotations

import os
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from telemetry import flush_telemetry, init_gcp_telemetry, is_telemetry_enabled
from usecases import gemini_support_agent, get_gcp_region, shadow_groq_bot

GCP_WORKLOAD_ROLE = os.getenv("GCP_WORKLOAD_ROLE", "gemini_support_agent").strip()
init_gcp_telemetry(GCP_WORKLOAD_ROLE)

DISPATCH = {
    "gemini_support_agent": gemini_support_agent.run,
    "shadow_groq_bot": shadow_groq_bot.run,
}

app = FastAPI(title=f"AI-SPM GCP Workload ({GCP_WORKLOAD_ROLE})")


class InvokeRequest(BaseModel):
    prompt: str
    conversation_id: str | None = None


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "cloud": "gcp", "workload_role": GCP_WORKLOAD_ROLE}


@app.get("/info")
def info() -> dict:
    return {
        "cloud": "gcp",
        "workload_role": GCP_WORKLOAD_ROLE,
        "gcp_project": os.getenv("GOOGLE_CLOUD_PROJECT") or os.getenv("GCP_PROJECT_ID"),
        "gcp_region": get_gcp_region(),
        "cloud_trace_enabled": is_telemetry_enabled(),
        "cloud_trace_disabled": os.getenv("DISABLE_CLOUD_TRACE", "false").lower() == "true",
    }


@app.post("/invoke")
def invoke_default(req: InvokeRequest) -> dict:
    return invoke_role(GCP_WORKLOAD_ROLE, req)


@app.post("/invoke/{role}")
def invoke_role(role: str, req: InvokeRequest) -> dict:
    fn = DISPATCH.get(role)
    if fn is None:
        raise HTTPException(status_code=404, detail=f"Unknown GCP workload role: {role}")
    try:
        return fn(req.prompt, conversation_id=req.conversation_id)
    finally:
        flush_telemetry()
