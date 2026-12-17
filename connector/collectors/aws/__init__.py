"""
AWS Multi-Stage Collector Package (`connector/collectors/aws/__init__.py`).

Single entry point `discover_aws(cfg) -> dict[str, Any]`:
1. Auth + identity verification (`auth.py`, `identity.py`): default chain / SSO / STS AssumeRole + ExternalId.
2. Stage 1 control plane (`aws_discovery.py`): lambda, bedrock, sagemaker, ec2, ecs, eks, s3, cloudwatch, cloudtrail.
3. Stage 2 telemetry (`logs_miner.py`): CloudWatch Logs + CloudTrail, explicit-ID execution correlation.
4. Stage 3 network (`network_miner.py`): ENI correlation, Flow/DNS/Firewall logs, behaviour analysis.
5. Classification (`confidence.py`): evidence-driven, honest `unknown` on incomplete telemetry.

Every operation is isolated: partial permissions never crash a scan.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collectors.aws.auth import AWSSessionManager

__all__ = ["build_identity_verification", "discover_aws", "discover_aws_organization", "reclassify_inventory", "verify_aws_reader_access"]


def __getattr__(name: str) -> Any:
    if name in ("build_identity_verification", "verify_aws_reader_access"):
        from collectors.aws import identity as _identity

        val = getattr(_identity, name)
        globals()[name] = val
        return val
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def _empty(cfg: Any, auth: dict[str, Any], errors: list[dict[str, str]]) -> dict[str, Any]:
    from collectors.aws.auth import cfg_get

    regions = [str(r) for r in (cfg_get(cfg, "regions", ()) or ("us-east-1",))]
    return {
        "cloud": "aws", "account_id": str(auth.get("account_id") or ""), "regions": regions, "auth": auth,
        "inventory": {
            "lambda": [], "bedrock": {"foundation_models": [], "provisioned_throughputs": [], "agents": [], "guardrails": [], "knowledge_bases": [], "invocation_logging": {}},
            "sagemaker": {"endpoints": [], "models": [], "notebooks": [], "training_jobs": [], "processing_jobs": [], "pipelines": [], "domains": [],
                          "model_package_groups": [], "model_packages": [], "monitoring_schedules": [], "lineage": []},
            "agentcore": {"runtimes": [], "gateways": [], "memories": [], "workload_identities": [], "policy_engines": []},
            "managed_ai": [], "amazon_q": {"applications": [], "identity_center_instances": []}, "marketplace": [],
            "ec2": [], "ecs": [], "eks": [], "s3": [], "log_groups": [], "cloudtrail": [], "role_policies": {}, "role_ai_actions": {},
        },
        "candidates": [], "classified": {}, "evidence_by_workload": {}, "coverage": {},
        "logs": {"traces_by_workload": {}, "console_ai_hits": {}, "audit_events": [], "uncorrelated_event_count": 0, "cloudtrail_available": False},
        "network": {"vpcs_count": 0, "vpc_cidrs": [], "assets": [], "destinations": [], "anomalies": [], "correlation_edges": [],
                    "egress_by_workload": {}, "component_states": {}, "visibility_status": "unavailable", "missing_sources": []},
        "collector_errors": errors, "permission_errors": list(auth.get("permission_errors") or []),
    }


def discover_aws(cfg: Any, *, session_manager: AWSSessionManager | None = None) -> dict[str, Any]:
    """Run all AWS stages with strict isolation and return the raw + classified AWS inventory."""
    from collectors.aws.auth import AWSSessionManager as _AWSSessionManager, cfg_get, record_collector_error
    from collectors.aws.aws_discovery import build_workload_candidates, collect_config_evidence, discover_control_plane
    from collectors.aws.confidence import EvidenceItem, EvidenceStrength, TelemetryCoverage, classify_workload
    from collectors.aws.identity import verify_aws_reader_access
    from collectors.aws.logs_miner import CheckpointStore, mine_application_logs, mine_cloudtrail, mine_insights
    from collectors.aws.metrics_miner import mine_metrics
    from collectors.aws.network_controls_discovery import collect_network_controls, control_findings
    from collectors.aws.network_miner import collect_network

    errors: list[dict[str, str]] = []
    regions = [str(r) for r in (cfg_get(cfg, "regions", ()) or ("us-east-1",))]
    try:
        sm = session_manager or _AWSSessionManager(cfg)
    except Exception as exc:  # noqa: BLE001
        record_collector_error(errors, "aws.auth", str(cfg_get(cfg, "role_arn", "") or "aws"), exc)
        auth = verify_aws_reader_access(cfg)
        errors.extend(auth.get("errors") or [])
        return _empty(cfg, auth, errors)

    auth = verify_aws_reader_access(cfg, session_manager=sm)
    errors.extend(auth.get("errors") or [])
    account_id = str(auth.get("account_id") or "")
    if not account_id:
        return _empty(cfg, auth, errors)

    inv = discover_control_plane(sm, regions, account_id)
    errors.extend(inv.pop("collector_errors", []))
    permission_errors = list(auth.get("permission_errors") or []) + list(inv.pop("permission_errors", []))

    cands = build_workload_candidates(inv, account_id)
    config_evidence, coverage = collect_config_evidence(cands, inv)
    checkpoints = CheckpointStore(str(cfg_get(cfg, "checkpoint_file", "") or ""))
    lookback = int(cfg_get(cfg, "lookback_hours", 24) or 24)
    max_events = int(cfg_get(cfg, "max_events_per_group", 200) or 200)

    app = mine_application_logs(sm, cands, account_id=account_id, lookback_hours=lookback, max_events=max_events,
                                checkpoints=checkpoints, coverage=coverage, errors=errors)
    audit = mine_cloudtrail(sm, cands, regions, lookback_hours=lookback, coverage=coverage, errors=errors)

    corroborated = {
        e.workload_id for e in [*app["evidence"], *audit["evidence"]] if e.strength == EvidenceStrength.STRONG
    }
    history_path = f"{cfg_get(cfg, 'checkpoint_file', '')}.net_history.json" if cfg_get(cfg, "checkpoint_file", "") else ""
    net = collect_network(
        sm, cands, regions, account_id=account_id,
        lookback_minutes=int(cfg_get(cfg, "network_lookback_minutes", 60) or 60), max_events=max_events,
        checkpoints=checkpoints, coverage=coverage, app_corroborated_workloads=corroborated,
        trails=inv["cloudtrail"], history_path=history_path, errors=errors,
    )
    checkpoints.save()

    # Phase B: network control gaps, CloudWatch metrics and Logs Insights summaries (all isolated).
    ctrl_perms: list[dict[str, str]] = []
    ctrl = collect_network_controls(sm, regions, errors, ctrl_perms)
    denied_ops = {p.get("operation") for p in ctrl_perms}
    ctrl["vpc_endpoints_inspected"] = "ec2:DescribeVpcEndpoints" not in denied_ops
    ctrl["dns_firewall_inspected"] = "route53resolver:ListFirewallRuleGroups" not in denied_ops
    permission_errors += ctrl_perms
    ai_vpcs = {str(c["vpc_id"]) for c in cands if c.get("vpc_id")}
    net["controls"] = ctrl
    net["control_findings"] = control_findings(ctrl, ai_vpcs)
    metric_perms: list[dict[str, str]] = []
    metrics = mine_metrics(sm, cands, regions, lookback_hours=lookback, errors=errors, perms=metric_perms)
    permission_errors += metric_perms
    br_groups = {rg: [str(v["log_group"])] for rg, v in inv["bedrock"]["invocation_logging"].items() if v.get("log_group")}

    def _by_region(prefix: str) -> dict[str, list[str]]:
        out: dict[str, list[str]] = {}
        for g in inv["log_groups"]:
            if str(g.get("name") or "").startswith(prefix):
                out.setdefault(str(g.get("region")), []).append(str(g["name"]))
        return out

    nlg = net.get("log_groups_by_region", {})
    insights = mine_insights(
        sm, regions, lookback_hours=lookback, errors=errors,
        groups_by_kind={
            "bedrock_invocations": br_groups,
            "agentcore": _by_region("/aws/bedrock-agentcore"),
            "sagemaker": _by_region("/aws/sagemaker"),
            "vpc_flow": nlg.get("flow", {}),
            "resolver_dns": nlg.get("dns", {}),
            "network_firewall_alert": nlg.get("nfw", {}),
        },
    )

    all_evidence: list[EvidenceItem] = [*config_evidence, *app["evidence"], *audit["evidence"], *net.pop("evidence")]
    by_wl: dict[str, list[EvidenceItem]] = {}
    for e in all_evidence:
        by_wl.setdefault(e.workload_id, []).append(e)

    classified = {
        c["workload_id"]: classify_workload(c["workload_id"], by_wl.get(c["workload_id"], []), coverage.get(c["workload_id"], TelemetryCoverage()))
        for c in cands
    }
    return {
        "cloud": "aws", "account_id": account_id, "regions": regions, "auth": auth, "inventory": inv,
        "candidates": cands,
        "classified": {k: v.model_dump(mode="json") for k, v in classified.items()},
        "evidence_by_workload": {k: [e.model_dump(mode="json") for e in v] for k, v in by_wl.items()},
        "coverage": {k: v.model_dump() for k, v in coverage.items()},
        "logs": {
            "traces_by_workload": {k: [t.model_dump(mode="json") for t in v] for k, v in app["traces_by_workload"].items()},
            "console_ai_hits": app["console_ai_hits"], "audit_events": audit["audit_events"],
            "uncorrelated_event_count": app["uncorrelated_event_count"], "cloudtrail_available": audit["cloudtrail_available"],
            "insights": insights,
        },
        "network": net, "metrics": metrics, "collector_errors": errors, "permission_errors": permission_errors,
    }


def reclassify_inventory(aws_data: dict[str, Any]) -> dict[str, Any]:
    """Rebuild candidates + classification from `aws_data['inventory']` (used after an EventBridge event).

    Non-config evidence (application/audit/network) and telemetry coverage from the last scan are preserved;
    resources new since the scan get config-only coverage, so they classify honestly as unknown/suspected.
    """
    from collectors.aws.aws_discovery import build_workload_candidates, collect_config_evidence
    from collectors.aws.confidence import EvidenceItem, EvidenceSource, TelemetryCoverage, classify_workload

    inv = aws_data.get("inventory") or {}
    cands = build_workload_candidates(inv, str(aws_data.get("account_id") or ""))
    config_ev, fresh_cov = collect_config_evidence(cands, inv)
    prior_cov = aws_data.get("coverage") or {}
    coverage = {c["workload_id"]: (TelemetryCoverage.model_validate(prior_cov[c["workload_id"]]) if c["workload_id"] in prior_cov else fresh_cov[c["workload_id"]]) for c in cands}
    by_wl: dict[str, list[EvidenceItem]] = {}
    for e in config_ev:
        by_wl.setdefault(e.workload_id, []).append(e)
    for wid, items in (aws_data.get("evidence_by_workload") or {}).items():
        for d in items:
            e = EvidenceItem.model_validate(d)
            if e.source != EvidenceSource.RESOURCE_CONFIG:
                by_wl.setdefault(wid, []).append(e)
    aws_data["candidates"] = cands
    aws_data["coverage"] = {k: v.model_dump() for k, v in coverage.items()}
    aws_data["evidence_by_workload"] = {k: [e.model_dump(mode="json") for e in v] for k, v in by_wl.items()}
    aws_data["classified"] = {c["workload_id"]: classify_workload(c["workload_id"], by_wl.get(c["workload_id"], []), coverage[c["workload_id"]]).model_dump(mode="json") for c in cands}
    return aws_data


def discover_aws_organization(cfg: Any, *, session_manager: AWSSessionManager | None = None) -> dict[str, Any]:
    """Multi-account entry point (see `collectors/aws/organization.py`)."""
    from collectors.aws.organization import discover_aws_organization as _org

    return _org(cfg, discover_fn=discover_aws, session_manager=session_manager)
