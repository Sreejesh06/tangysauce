# Cross-cloud harmonisation: normalisation, agent discovery, causal graph, observability, workflow, web layout, final AI Passport

> **How to use this file as a Claude Code prompt.** Open Claude Code in `E:\Truvan-AI\cloud-discovery` and say:
> "Read `docs/HARMONISATION_PLAN.md` and execute it step by step (H0 to H6). Report after each step, keep Azure output identical (golden snapshot), keep everything additive, make no commits unless I ask, and stop for approval before any change to a live cloud account."
> On approval, the first action is to save this file unchanged to `E:\Truvan-AI\cloud-discovery\docs\HARMONISATION_PLAN.md`.

## Context
AWS now has discovery, monitoring, controls and integrations, but the *product layer* is still Azure-first and uneven:
- `connector/normalizer.py` (1,113 lines) is Azure-shaped, with ~12 scattered `if cloud_name == "aws"` branches (lines ~373, 444, 450, 465, 478, 498, 520, 536, 580, 593, 616, 634). Every new cloud means editing the middle of `normalize_posture` / `build_passports`.
- The blast-radius graph (`analyzer/benchmark_engine.py::_build_topology_graph`, ~1233) is rooted at an "Azure Sub" node with `GraphNode/GraphEdge` carrying no evidence or confidence.
- Observability is per-cloud ad-hoc state (Azure diagnostics, AWS telemetry states), not one comparable model.
- Frontend: three separate surface views (Azure 1,807 / AWS 549 lines) with duplicated logic, plus `RegistryPassportsView.jsx` (1,874) and `postureAdapter.js` (1,384) holding per-cloud copy.
- The user wants: one harmonised model so the end result needs little per-cloud effort, a cross-cloud causal graph, observability, workflows, a richer page, and a final **AI Passport** (existing 11-section `AIPassport`, `build_passports`, `/api/passports`, `aibom.py`).

Decisions from the user: keep the three cloud views and add a **unified layer** on top; **cloud-neutral passport + export**; **one cross-cloud causal graph**; **all four workflows** (governance lifecycle, remediation/control, scan pipeline, guided walkthrough).

Invariants to keep: Azure output must not change (golden snapshot test); everything additive; never store prompts/secret values/env values (redactor stays central); advisory-only remediation, controls opt-in (dry-run, token, confirm); honest states (`unknown`/`silent` never shown as "on"/"safe"); UI never persists control tokens.

## Approach: harmonise at the data layer so the UI stays thin
### H0 - Baseline (before refactoring)
- Capture a golden snapshot of Azure `normalize_posture` + `build_passports` + topology output from existing demo/test fixtures (`connector/demo_data/`, `tests/`), and assert unchanged after each step.
- Run the existing test suite as the baseline.

### H1 - Cloud adapter layer for normalisation (`connector/cloud_adapters/`)
- `base.py`: `CloudAdapter` protocol: `tenant_ref(w, summary)`, `resource_meta(raw)`, `tags`, `exposure`, `network_placement`, `guardrails`, `invocation_logging`, `credential_refs`, `data_reach`, `iac_source`, `method_ids`, `region`.
- `azure.py` (move current default logic unchanged), `aws.py` (lift the existing `cloud_name == "aws"` branches).
- `normalizer.normalize_posture` / `build_passports` call `adapter_for(w.cloud)`; the loop body becomes cloud-free. Method catalogs per cloud replace `_FALLBACK_METHOD_CATALOG` Azure-only IDs (`R01`...): add `A*` method IDs so `field_evidence` provenance is correct for AWS.
- Adding a fourth cloud later = one adapter file.

### H2 - Observability coverage model + Passport v2
- New `ObservabilityCoverage` (in `models.py`, built by `analyzer/observability.py`): per workload and per cloud, signals `application_telemetry | audit | network_flow | dns | model_invocation_logging | metrics | guardrail_logging`, each `on | off | silent | unknown | not_applicable` + source + note. Derived from existing state: Azure diagnostics/App Insights flags, AWS telemetry assurance + `TelemetryCoverage`/Data Access map/metrics status/classification `telemetry_complete`. Rule: missing data is `unknown`, never `on`.
- `CommonAssetRecord` gains additive `observability`, `classification_evidence`, `network_attribution`; `GET /api/observability?cloud=` returns per-cloud coverage % and per-workload detail.
- `AIPassport` gains additive sections (existing 11 unchanged): `classification_evidence` (strength, confidence, sources), `network` (egress hosts, attribution confidence, ambiguity), `observability` (coverage), `controls` (guardrails, applicable policy, quarantine readiness, IaC managed/unmanaged), `lineage` (first seen, scans, change events, registry state + SLA), `cloud_specific` (cloud-keyed blob for fields with no neutral home). Built through the adapters.
- Exports: `GET /api/passports/{id}?format=json|md|html` (self-contained printable one-page HTML, print CSS, redacted), extend `connector/aibom.py` CycloneDX components with AWS assets and passport references; `GET /api/aibom?cloud=`.

### H3 - Cross-cloud causal graph (`analyzer/causal_graph.py`)
- Neutral models `CausalNode` / `CausalEdge` (additive to `GraphNode/GraphEdge`): node kinds `cloud | identity | workload | agent | model | tool | data | egress | control`; edge types `assumes_identity | invokes_model | calls_tool | reads_data | egresses_to | governed_by | observed_by | delegates_to`; each edge carries `evidence[]`, `confidence`, `source` (trace, audit, flow, IAM, IaC) and `uncertain` flag.
- Builder reuses the Azure logic from `_build_topology_graph` (so Azure parity) and adds: AWS (role->workload, Bedrock/SageMaker invocations from audit, ENI attribution with `uncertain`). One root per cloud under a common `org` root.
- `GET /api/causal-graph?cloud=&workload=`; keep `blast_radius` field for backward compatibility. Frontend `InteractiveFlowchart.jsx` / `FlowNodeInspector.jsx` read the new model (edge evidence shown in the inspector; dashed = uncertain).

### H4 - Workflow backend
- **Governance lifecycle:** state machine on `RegistryRecord` (`registry_store.py`): DISCOVERED -> CLASSIFIED -> OWNER_ASSIGNED -> APPROVED/REJECTED -> REMEDIATING -> VERIFIED -> RETIRED, with append-only event log and the existing 72-h SLA; extend `POST /api/registry/{id}/triage`, add `GET /api/workflow/{id}` and `GET /api/workflow/summary`. Cloud-neutral (works for aws/gcp ids already in `asset_id`).
- **Remediation & control workflow:** one `GET /api/workflow/{id}/remediation` that composes `/api/remediate` advice, `GET /api/aws/controls/plan` items and quarantine dry-run (Azure: advisory only, states "no execution path"), with `execution_enabled` flags so the UI knows which step is possible.
- **Scan pipeline:** capture per-stage timings/status in `_execute_live_scan_unlocked` (collector, correlator, classifier, benchmark, normalizer) per cloud; `GET /api/pipeline` returns stages with `ok|partial|failed`, `collector_errors` counts, coverage.

### H5 - Frontend (keep the three views, add a unified layer)
- New shared components in `components/shared/`: `CloudBadge`, `StatusPill`, `CoverageMeter`, `EvidenceList`, `SectionCard`, `ConfidenceBar`, `Stepper`. Adopt in new views first; migrate the three surface views only where trivial (no big rewrite).
- New/upgraded views (tabs in `App.jsx` `EXEC_TABS`): 
  - **Overview (upgraded):** cross-cloud KPI strip, cloud comparison matrix (workloads, shadow, agents, risk, observability %, control readiness, IaC managed %), top risky assets across clouds, recent drift.
  - **Topology:** cross-cloud causal graph with cloud/kind filters and edge-evidence inspector.
  - **Observability (new):** coverage heatmap (workload x signal) with honest `silent/unknown` states and a per-cloud fix hint.
  - **Workflow (new):** lifecycle board (kanban by state + SLA badges), remediation stepper (advice -> dry-run -> confirm -> verify), scan-pipeline strip.
  - **Registry & Passports (upgraded):** new passport sections, export buttons (JSON / AI-BOM / printable page), cloud filter.
  - **AWS posture tab:** add the missing Phase A-D sections (AgentCore, Managed AI, billing, SCC, metrics, egress controls, classification evidence, flow attribution, events/integrations, quarantine readiness).
- Layout: wider content area, two-column sections with sticky cloud filter, denser cards; `postureAdapter.js` gets a `cloudLabels` map (resource-kind names per cloud) replacing scattered per-cloud strings.
- `GuidedWalkthrough.jsx`: add steps for unified Overview, AWS posture, Causal graph, Workflow, Passport export.
- Demo mode: refresh demo fixtures (`connector/demo_data/`, `AISPM_DEMO_INCLUDE_AWS`) so AWS demo data populates the new fields.

### H6 - Verify and report
Per workstream: tests first, then wire. Report after each (H0-H6).

## Critical files
Backend: `connector/normalizer.py`, new `connector/cloud_adapters/*`, `connector/analyzer/{causal_graph,observability}.py`, `connector/analyzer/benchmark_engine.py` (~1233 topology, ~2315 summary assembly), `connector/models.py` (additive), `connector/registry_store.py`, `connector/aibom.py`, `connector/main.py` (endpoints, pipeline timing), `connector/demo_data/*`.
Frontend: `frontend/src/App.jsx`, `components/dashboard/{TriageOverview,InteractiveFlowchart,FlowNodeInspector,RegistryPassportsView,AWSSurfaceView,GuidedWalkthrough}.jsx`, new views + `components/shared/*`, `utils/postureAdapter.js`.
Reuse: `redactor.sanitize_evidence_payload/hash_ref`, `collectors/aws/confidence.py` (classification), `integrations/cnapp_siem.py` telemetry-assurance states, `registry_store` SLA, existing `/api/passports`, `/api/aibom`.

## Verification
- `pytest -q` (205 passing today) stays green; new tests: Azure golden snapshot unchanged; adapter parity (same schema invariants for azure/aws fixtures: no empty required fields); passport sections populated for all clouds and redacted; observability never reports `on` without evidence; causal-graph edges all carry evidence/confidence and `uncertain` for shared-ENI/subnet; workflow state transitions + SLA; pipeline endpoint with a failing collector shows `partial`.
- `pyright` on new files (repo baseline has ~112 pre-existing errors in unrelated files); `npm run build`.
- Live: `cli.py scan --cloud all` against the AWS profile ( `truvan-aws` if creds still valid), start the app, open each tab (`run` skill / browser) and confirm the unified Overview, causal graph, observability heatmap, workflow board and passport export render with real data.
- Honest report of what stays UNVERIFIED.

## Open decisions (defaults chosen unless you object)
- Passport v2 is purely additive (existing 11 sections unchanged) so current consumers keep working.
- PDF is produced by the browser's print of the one-page HTML (no new server dependency).
- Control execution from the UI only appears when the server reports it enabled; tokens are held in memory for the session, never stored.
