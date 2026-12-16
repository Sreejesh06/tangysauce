# ADR-010: Enforcement Boundary (Reader-Only Connector vs. Runtime Enforcement Adapter)

- **Status:** Accepted

## Context
Cloud security teams routinely require zero-mutation, read-only permissions during discovery and posture onboarding, whereas runtime AI governance requires inline request/tool interception and automated remediation. Mixing write permissions or inline blocking into the discovery connector increases blast radius and blocks Day-1 customer adoption.

## Options
1. Add write IAM roles and inline runtime proxy/webhook enforcement inside `cloud-connector`.
2. Maintain a strict boundary: keep `cloud-connector` 100% read-only (`Reader` role, `DataActions: []`, `advisory_only=True`) and isolate runtime enforcement into a separate optional enforcement adapter package/service.

## Decision
Choose **Option 2**:
- **Discovery & Posture Plane (`cloud-connector`):** Strictly read-only (`Reader` `acdd72a7-3385-48ef-bd42-f606fba81ae7`, `DataActions: []`). All `BenchmarkFinding` and `AssistedRemediationResponse` outputs remain `advisory_only=True`.
- **Runtime Enforcement Plane (separate out-of-repo adapter):**
  - *AI/API Gateway Layer:* Azure APIM AI Gateway policies (`llm-token-limit`, `llm-content-safety`, `llm-semantic-cache-lookup`) and Azure Firewall / NSG egress deny rules.
  - *Agent Harness Lifecycle Hook Layer:* Separate SDK/sidecar adapter implementing `pre_model_call`, `pre_tool_call`, `post_tool_call`, and `pre_handoff` hooks with progressive modes (`monitor`, `guide`, `confirm`, `block`).
  - *Cloud Quarantine Layer:* Separate least-privilege CI/CD or SOAR automation executing human-approved IaC/CLI patches.

## Evidence
- https://learn.microsoft.com/en-us/azure/role-based-access-control/built-in-roles/general
- https://learn.microsoft.com/en-us/azure/api-management/llm-token-limit-policy
- `connector/auth_verifier.py`, `connector/models.py`

## Impact on Code
- Preserve `is_least_privilege_reader` (`DataActions == []`) and `advisory_only=True` invariants across `connector/auth_verifier.py` and `connector/analyzer/benchmark_engine.py`.
