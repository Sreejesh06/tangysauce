"""
Cloud Monitoring AI usage metrics (`connector/collectors/gcp/metrics_miner.py`).

Reads `projects/{p}/timeSeries` for `aiplatform.googleapis.com/*`, `discoveryengine.googleapis.com/*` and
`run.googleapis.com/request_count`, then keeps ONLY aggregates per series: total (delta/cumulative), median, max and point count.
Metric label values (other than the HTTP response class) and raw points are never stored. Metrics carry no prompt content.

UNVERIFIED against a live project: exact metric type names/labels (matched by prefix so renamed metrics still surface),
Discovery Engine resource labels, and the shape of distribution values.
A denied read is `not_accessible` (never "zero usage").
"""

from __future__ import annotations

import statistics
from datetime import datetime, timedelta, timezone
from typing import Any

from collectors.gcp.auth import GcpRestError, gcp_get_paginated, parse_project_ids, record_collector_error

MONITORING_URL = "https://monitoring.googleapis.com/v3/projects/{project}/timeSeries"
DESCRIPTORS_URL = "https://monitoring.googleapis.com/v3/projects/{project}/metricDescriptors"
# A timeSeries query accepts exactly ONE metric type (live-verified: a prefix filter returns HTTP 400), so descriptors are listed first.
FAMILIES: tuple[tuple[str, str | None], ...] = (
    ("aiplatform", "aiplatform.googleapis.com/"),
    ("discoveryengine", "discoveryengine.googleapis.com/"),
    ("run", None),  # fixed single metric
)
RUN_METRICS = ("run.googleapis.com/request_count",)
# Live-verified: aiplatform lists 200+ descriptors (mostly quota / feature-store / matching-engine) and discoveryengine hundreds of `quota/` types,
# so usage metrics are selected by name instead of "first N".
INCLUDE_TOKENS = ("generate_content", "model_invocation", "token_count", "prediction_count", "prediction/online", "engine/request_count", "agent_session", "agent_turn", "error_count", "response_count")
EXCLUDE_TOKENS = ("quota/", "featurestore", "featureonlinestore", "matching_engine", "multi_region", "global_", "dataconnector", "latenc")
MAX_TYPES_PER_FAMILY = 30
DESCRIPTOR_PAGES = 5
RESOURCE_LABEL_WHITELIST = ("service_name", "endpoint_id", "model_user_id", "location", "engine_id", "revision_name")
MAX_SERIES_PER_FILTER = 200


def _num(value: dict[str, Any]) -> float | None:
    if "int64Value" in value:
        return float(value["int64Value"])
    if "doubleValue" in value:
        return float(value["doubleValue"])
    dist = value.get("distributionValue")
    if isinstance(dist, dict) and "count" in dist:
        return float(dist["count"])
    return None


def summarize_series(ts: dict[str, Any]) -> dict[str, Any] | None:
    """Aggregates only. Points arrive newest-first."""
    values = [v for p in ts.get("points") or [] if isinstance(p, dict) and (v := _num(p.get("value") or {})) is not None]
    if not values:
        return None
    kind = str(ts.get("metricKind") or "")
    if kind == "DELTA":
        total: float | None = sum(values)
    elif kind == "CUMULATIVE":
        total = max(0.0, values[0] - values[-1]) if len(values) > 1 else values[0]
    else:
        total = None
    resource = ts.get("resource") or {}
    metric = ts.get("metric") or {}
    labels = {k: str(v) for k, v in (resource.get("labels") or {}).items() if k in RESOURCE_LABEL_WHITELIST}
    response_class = str((metric.get("labels") or {}).get("response_code_class") or "")
    return {
        "metric_type": str(metric.get("type") or ""),
        "kind": kind,
        "resource_type": str(resource.get("type") or ""),
        "resource": labels,
        **({"response_code_class": response_class} if response_class else {}),
        "total": total,
        "median": statistics.median(values),
        "max": max(values),
        "points": len(values),
    }


def collect_ai_metrics(cfg: Any, token: str, *, window_hours: int = 24) -> dict[str, Any]:
    project_ids = parse_project_ids(cfg)
    now = datetime.now(timezone.utc)
    start = (now - timedelta(hours=window_hours)).strftime("%Y-%m-%dT%H:%M:%SZ")
    end = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    errors: list[dict[str, str]] = []
    series: list[dict[str, Any]] = []
    denied = readable = 0
    for pid in project_ids:
        for name, prefix in FAMILIES:
            types: list[str] = list(RUN_METRICS)
            if prefix:
                try:
                    descs = gcp_get_paginated(
                        DESCRIPTORS_URL.format(project=pid), token, list_key="metricDescriptors",
                        params={"filter": f'metric.type = starts_with("{prefix}")', "pageSize": 200}, max_pages=DESCRIPTOR_PAGES,
                    )
                except GcpRestError as exc:
                    if exc.status_code != 404:
                        denied += 1
                        record_collector_error(errors, f"gcp.metrics.{name}.descriptors", f"projects/{pid}", exc)
                    continue
                except Exception as exc:  # noqa: BLE001
                    denied += 1
                    record_collector_error(errors, f"gcp.metrics.{name}.descriptors", f"projects/{pid}", exc)
                    continue
                all_types = sorted({str(d.get("type") or "") for d in descs if str(d.get("type") or "").startswith(prefix)})
                types = [t for t in all_types if any(k in t for k in INCLUDE_TOKENS) and not any(k in t for k in EXCLUDE_TOKENS)][:MAX_TYPES_PER_FAMILY]
            fam_ok = False
            for mtype in types:
                try:
                    rows = gcp_get_paginated(
                        MONITORING_URL.format(project=pid), token, list_key="timeSeries",
                        params={"filter": f'metric.type = "{mtype}"', "interval.startTime": start, "interval.endTime": end, "view": "FULL", "pageSize": 100}, max_pages=3,
                    )
                except GcpRestError as exc:
                    if exc.status_code != 404:
                        denied += 1
                        record_collector_error(errors, f"gcp.metrics.{name}", f"projects/{pid}", exc)
                    continue
                except Exception as exc:  # noqa: BLE001
                    denied += 1
                    record_collector_error(errors, f"gcp.metrics.{name}", f"projects/{pid}", exc)
                    continue
                fam_ok = True
                for ts in rows[:MAX_SERIES_PER_FILTER]:
                    if (sm := summarize_series(ts)) is not None:
                        series.append({"project_id": pid, **sm})
            readable += 1 if (fam_ok or prefix) else 0

    by_workload: dict[str, dict[str, Any]] = {}
    project_totals: dict[str, float] = {}
    for s in series:
        if s["total"] is None:
            continue
        project_totals[s["metric_type"]] = project_totals.get(s["metric_type"], 0.0) + s["total"]
        key = s["resource"].get("service_name") or s["resource"].get("endpoint_id")
        if not key:
            continue
        w = by_workload.setdefault(str(key), {"requests_24h": 0.0, "errors_24h": 0.0, "metrics": {}})
        w["metrics"][s["metric_type"]] = w["metrics"].get(s["metric_type"], 0.0) + s["total"]
        if s["metric_type"].endswith("request_count") or s["metric_type"].endswith("prediction_count"):
            w["requests_24h"] += s["total"]
            if s.get("response_code_class") in {"4xx", "5xx"}:
                w["errors_24h"] += s["total"]
    status = "not_accessible" if project_ids and readable == 0 and denied else ("available" if readable else "unavailable")
    return {
        "status": status, "window_hours": window_hours, "series": series, "by_workload": by_workload,
        "project_totals": project_totals, "collector_errors": errors,
    }
