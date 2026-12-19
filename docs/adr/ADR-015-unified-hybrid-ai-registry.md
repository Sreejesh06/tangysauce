# ADR-015: Unified Hybrid AI Registry & Proposal-Based Reconciliation

- **Status:** Accepted
- **Date:** 2026-12-19
- **Amends:** [ADR-011](ADR-011-persistence-multi-tenant-migration.md)
- **Primary Modules:** `connector/engineering_matcher.py`, `connector/registry_store.py`, `connector/declared_registry_store.py`, `connector/reconciliation.py`, `connector/routers/registry_router.py`, `connector/collectors/iac_core.py`, `connector/collectors/cicd_scanner.py`, `connector/collectors/mcp_manifest.py`, `connector/provider_contract.py`

## Context

Cloud discovery, declared inventory imports (CSV/JSON/CycloneDX/manual), and remote SCM/CI-CD/IaC scans all exist in the connector, but three gaps undermine trust in the AI Registry:

1. **Implicit auto-approval from engineering signals.** Matching a cloud workload to Terraform with an `owner` tag (or a bare cloud `owner` tag with no IaC or declared-register match) transitioned the workload straight to `REGISTERED` (`APPROVED_AI`). Engineering evidence proves how a workload was built or deployed — not that governance approved it.
2. **Asymmetric coverage handling (false shadows).** When SCM/IaC scanning is unconfigured, partial, truncated, or fails on a subset of repositories, unmatched discovered assets were treated identically to confirmed shadow AI, or previously stored `iac:*` evidence was wiped.
3. **Fragmented reconciliation state and missing drift baselines.** Local regex IaC parsers duplicated `iac_core.py`, flat `list[str]` evidence could not carry structured match provenance or confidence tiers, post-approval drift lacked an immutable baseline snapshot (including MCP manifest hashes), and `WorkflowStore` mapped `FLAG_SHADOW` to `REJECTED`.

## Decision

1. **Consolidate inside one database (`ai_registry.sqlite3` / PostgreSQL via `connector/db.py`).**
   Do not introduce a separate parallel store. Keep `AIRegistryStore` as the runtime governance system of record, `DeclaredRegistryStore` for customer-declared registers (extended with `relation_type` on `registry_links` for M:N shared infrastructure), and add:
   - `scm_repo_snapshots` — per-repository last-known-good snapshots so `status="partial"` scans update healthy repositories while retaining errored repositories with `stale=1`.
   - `ai_registry_audit` — append-only audit log for human triage, bulk approvals, policy approvals, drift transitions, and SoD warnings.
   - `registry_stakeholders` & `registry_approval_policies` — optional authority matrix and standing approval policies with `review_by` expiry.

2. **Orthogonal 3-axis state model (strictly additive over `CommonAssetRecord`, `AIPassport`, and legacy `ValidationStatus`).**
   - **Axis 1 — `reconciliation_state` (machine-owned, recomputed every scan):**
     `MATCHED_DECLARED`, `MATCHED_ENGINEERED_DETERMINISTIC`, `MATCHED_ENGINEERED_STRUCTURAL`, `PROVIDER_MANAGED_IMPLICIT`, `INHERITED_CHILD`, `UNATTRIBUTED_COVERAGE_GAP`, `UNMATCHED_SHADOW`. Non-cloud buckets (`DECLARED_NOT_DEPLOYED`, `EXTERNAL_SAAS_CODE_ONLY`) are surfaced separately.
   - **Axis 2 — `governance_state` (human-owned decision state):**
     - `REGISTERED` (legacy `APPROVED_AI`) requires one of three explicit `approval_basis` values: `human`, `policy`, or `client_registry` (`declared_status == "approved"`).
     - `PROPOSED_APPROVED` (legacy `PENDING_REVIEW`) is the landing state for Tier-1/Tier-2 engineered matches and draft/proposed declared entries, with a 120-hour approval SLA.
     - `UNREGISTERED_IN_GRACE` (legacy `PENDING_REVIEW`) holds fresh `UNMATCHED_SHADOW` assets during the grace window and pauses the SLA clock (`grace_reason="SCM_COVERAGE_GAP"`) for `UNATTRIBUTED_COVERAGE_GAP`.
     - `SHADOW` (legacy `SHADOW_AI`) holds `UNMATCHED_SHADOW` past grace (or with immediate positive shadow signals) or manually flagged assets.
     - `ACCEPTED_SHADOW` (legacy `SHADOW_AI` with `waiver_active=True`) represents a time-boxed waiver requiring `owner`, `notes`, `ticket_ref`, and `waiver_expires_at`.
     - `REJECTED` (sticky; legacy `REJECTED_AI`) never loops back to `SHADOW` and never auto-rehabilitates when IaC is added later.
     - `RETIRED` (legacy `RETIRED`).
   - **Axis 3 — `integrity_drift_state` + `change_pending_flag` (computed vs. pinned `approved_baseline_json`):**
     `IN_SYNC`, `CONFIG_DRIFTED`, `SUBSTANTIAL_MODIFICATION`, `IAC_LINK_BROKEN`, `WAIVER_EXPIRED`, `POLICY_VIOLATION_ACTIVE`, `RESURRECTED`.

3. **Default `AISPM_OWNER_TAG_REGISTERS=false`.**
   Cloud `owner` tags and IaC `owner_hint` populate `owner` / suggested ownership metadata only; they do not satisfy registration without an explicit approval basis.

4. **Symmetric SCM coverage guard and tiered matching without fuzzy or LLM auto-approval.**
   - Unmatched cloud workloads become `UNMATCHED_SHADOW` only when `(cloud, scope)` SCM coverage is `COMPLETE` or a positive shadow signal is present; otherwise they are classified as `UNATTRIBUTED_COVERAGE_GAP`.
   - Hard disqualifiers (cloud mismatch, incompatible canonical `resource_type`, account/subscription/project or region mismatch, untrusted Git ref such as archived repos, and multi-match ambiguity) run before any matching tier.
   - Tier 1 (`0.90–1.00`, deterministic) and Tier 2 (`0.65–0.89`, structural) propose `PROPOSED_APPROVED`. Tier 3 (`0.25–0.64`, SDK/model mentions, unresolved dynamic HCL, unverified tags, fuzzy candidates) emits `CONSUMED_BY` edges or candidate hints only and never proposes approval.
   - No LLM calls participate in matching, classification, or approval decisions.

5. **Zero-secret, zero-prompt-content, read-only boundary.**
   - Raw `.tfstate` ingestion is disallowed; matching relies on static HCL, safe `.tfvars`, sanitized plan JSON hints, provenance tags (`yor_trace`, `git_repo`, `git_file`, CloudFormation logical IDs), CI/CD deploy targets, and privacy-safe MCP `manifest_sha256` hashes (env var key names only, never values).
   - Reconciliation remains strictly read-only and never imports from `connector/controls/`.

6. **Progressive Stakeholder Authority & Separation of Duties (SoD).**
   - Default `enforcement_mode="advisory"` logs SoD warnings (`actor == owner`) without blocking small teams lacking IdP SCIM setup.
   - Enterprise `enforcement_mode="enforced"` rejects self-approval and bot/service-account approvers with HTTP `409 Conflict`.

## Consequences

- Existing golden snapshots, `CommonAssetRecord`, `AIPassport`, and CycloneDX 1.7 AIBOM exports remain valid with strictly additive fields.
- Teams connecting zero or partial SCM repositories see honest coverage gaps instead of false shadow floods.
- Partial SCM scan errors preserve last-known-good IaC provenance marked `stale=true` instead of wiping matches.
- Post-approval configuration weakening, IaC deletion, or MCP manifest mutation deterministically raises `change_pending_flag=True` for re-review.
