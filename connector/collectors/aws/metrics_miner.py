"""
CloudWatch Metrics (`GetMetricData`) for AI namespaces, attached to workloads as telemetry/baseline inputs.

Namespaces: AWS/Bedrock-AgentCore (plus Bedrock-AgentCore and AWS/BedrockAgentCore variants), AWS/Bedrock, AWS/SageMaker and Managed AI service namespaces.
Metrics are matched to a workload only when a metric dimension value equals the workload's name or resource id.
Only numeric aggregates are stored.
"""

from __future__ import annotations

import statistics
from datetime import datetime, timedelta, timezone
from typing import Any

from collectors.aws.auth import AWSSessionManager, call_with_retry, paginate_manual
from collectors.aws.common import _isolated

AGENTCORE_METRIC_NAMESPACES: tuple[str, ...] = (
    "AWS/Bedrock-AgentCore", "Bedrock-AgentCore", "AWS/BedrockAgentCore",
)
AI_METRIC_NAMESPACES: tuple[str, ...] = (
    *AGENTCORE_METRIC_NAMESPACES,
    "AWS/Bedrock", "AWS/SageMaker", "AWS/Comprehend", "AWS/Rekognition", "AWS/Textract",
    "AWS/Translate", "AWS/Polly", "AWS/Kendra", "AWS/Lex", "AWS/Transcribe",
)
MAX_METRICS_PER_NAMESPACE = 100
QUERY_CHUNK = 50
PERIOD_SECONDS = 3600


def mine_metrics(
    sm: AWSSessionManager, cands: list[dict[str, Any]], regions: list[str], *, lookback_hours: int, errors: list[dict[str, str]], perms: list[dict[str, str]] | None = None,
) -> dict[str, Any]:
    """Return {"by_workload": {workload_id: [metric summary]}, "namespaces_seen": [...]}."""
    perms = perms if perms is not None else []
    end = datetime.now(timezone.utc)
    start = end - timedelta(hours=max(1, lookback_hours))
    keys: dict[str, set[str]] = {}
    for c in cands:
        for k in {str(c["name"]), str(c["resource_id"]), str(c["resource_id"]).rsplit("/", 1)[-1]}:
            keys.setdefault(k, set()).add(c["workload_id"])
    by_wl: dict[str, list[dict[str, Any]]] = {}
    seen: set[str] = set()
    seen_keys: set[tuple[str, str, str, str, tuple[tuple[str, str], ...]]] = set()
    for region in regions:
        cw = sm.get_client("cloudwatch", region)
        for ns in AI_METRIC_NAMESPACES:
            metrics = _isolated(
                f"cloudwatch:ListMetrics:{ns}",
                lambda n=ns: paginate_manual(cw, "list_metrics", "Metrics", token_param="NextToken", token_response_key="NextToken", service="cloudwatch", region=region, max_pages=3, Namespace=n),
                errors, perms, region=region, default=[],
            )[:MAX_METRICS_PER_NAMESPACE]
            queries: list[dict[str, Any]] = []
            owners: dict[str, tuple[set[str], str, str, str, tuple[tuple[str, str], ...]]] = {}
            for i, m in enumerate(metrics):
                dims = m.get("Dimensions") or []
                matched: set[str] = set()
                for d in dims:
                    matched |= keys.get(str(d.get("Value")), set())
                if not matched:
                    continue
                qid = f"m{len(queries)}"
                queries.append({"Id": qid, "MetricStat": {"Metric": {"Namespace": ns, "MetricName": m.get("MetricName"), "Dimensions": dims}, "Period": PERIOD_SECONDS, "Stat": "Sum"}, "ReturnData": True})
                canonical_dims = tuple(sorted((str(d.get("Name") or ""), str(d.get("Value") or "")) for d in dims))
                owners[qid] = (matched, ns, str(m.get("MetricName")), ",".join(f"{d.get('Name')}={d.get('Value')}" for d in dims), canonical_dims)
            for j in range(0, len(queries), QUERY_CHUNK):
                chunk = queries[j:j + QUERY_CHUNK]
                resp = _isolated(
                    f"cloudwatch:GetMetricData:{ns}",
                    lambda q=chunk: call_with_retry(cw.get_metric_data, service="cloudwatch", region=region, MetricDataQueries=q, StartTime=start, EndTime=end),
                    errors, perms, region=region, default={},
                )
                for r in (resp or {}).get("MetricDataResults", []) or []:
                    vals = [float(v) for v in r.get("Values") or []]
                    if not vals:
                        continue
                    matched, namespace, name, dims, canonical_dims = owners.get(str(r.get("Id")), (set(), ns, "", "", ()))
                    canonical_ns = AGENTCORE_METRIC_NAMESPACES[0] if namespace in AGENTCORE_METRIC_NAMESPACES else namespace
                    summary = {"namespace": namespace, "metric": name, "dimensions": dims, "region": region, "points": len(vals), "total": round(sum(vals), 2),
                               "median": round(statistics.median(vals), 2), "max": round(max(vals), 2)}
                    added = False
                    for wid in matched:
                        dedup_key = (wid, region, canonical_ns, name, canonical_dims)
                        if dedup_key in seen_keys:
                            continue
                        seen_keys.add(dedup_key)
                        by_wl.setdefault(wid, []).append(summary)
                        added = True
                    if added:
                        seen.add(namespace)
    return {"by_workload": by_wl, "namespaces_seen": sorted(seen)}
