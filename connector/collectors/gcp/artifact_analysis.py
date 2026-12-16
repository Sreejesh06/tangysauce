"""
GCP Artifact Analysis (Container Analysis API v1) Collector
(`connector/collectors/gcp/artifact_analysis.py`).

Queries `containeranalysis.googleapis.com/v1/projects/{project_id}/occurrences`
for `VULNERABILITY` and `PACKAGE` occurrences (read-only), normalizes container
image URIs across registry/digest/tag variants, and summarizes per-image CVEs
and AI/ML package exposure. Gracefully handles HTTP 403/404 as
`status="rbac_or_api_required"` without breaking the scan.
"""

from __future__ import annotations

import re
from typing import Any

from collectors.gcp.auth import (
    GcpRestError,
    as_dict,
    as_list,
    gcp_get_paginated,
    parse_project_ids,
    record_collector_error,
)
from registry import AI_PACKAGE_HINTS

GCP_AI_PACKAGE_HINTS: tuple[str, ...] = tuple(
    dict.fromkeys(
        (
            *AI_PACKAGE_HINTS,
            "google-genai",
            "google-cloud-aiplatform",
            "vertexai",
            "gemini",
            "pytorch",
            "huggingface",
            "sentence-transformers",
        )
    )
)

SEVERITY_BUCKETS: dict[str, str] = {
    "CRITICAL": "critical_count",
    "HIGH": "high_count",
    "MEDIUM": "medium_count",
    "LOW": "low_count",
}
CVE_RE = re.compile(r"(CVE-\d{4}-\d{4,}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})", re.IGNORECASE)


def normalize_image_uri(raw_uri: str) -> str:
    """Strip URL scheme from a container resource URI for cross-API matching."""
    uri = str(raw_uri or "").strip()
    for prefix in ("https://", "http://"):
        if uri.lower().startswith(prefix):
            uri = uri[len(prefix) :]
            break
    return uri


def canonical_image_uri(raw_uri: str) -> str:
    """Return registry/repo/image without scheme, @sha256 digest, or :tag."""
    uri = normalize_image_uri(raw_uri)
    if "@sha256:" in uri:
        uri = uri.split("@sha256:", 1)[0]
    last_slash = uri.rfind("/")
    last_colon = uri.rfind(":")
    if last_colon > last_slash:
        uri = uri[:last_colon]
    return uri.lower()


def _extract_cve_id(occ: dict[str, Any], vuln: dict[str, Any]) -> str:
    for candidate in (
        str(occ.get("noteName") or ""),
        str(vuln.get("shortDescription") or ""),
        str(vuln.get("longDescription") or ""),
    ):
        match = CVE_RE.search(candidate)
        if match:
            return match.group(1).upper()
    note_name = str(occ.get("noteName") or "").strip()
    if "/notes/" in note_name:
        return note_name.rsplit("/notes/", 1)[-1]
    return ""


def _is_ai_package(pkg_name: str) -> bool:
    low = str(pkg_name or "").strip().lower()
    return bool(low) and any(hint in low for hint in GCP_AI_PACKAGE_HINTS)


def _new_image_bucket(exact_uri: str, norm_uri: str, canonical: str) -> dict[str, Any]:
    return {
        "uri": norm_uri,
        "exact_uri": exact_uri,
        "canonical_uri": canonical,
        "critical_count": 0,
        "high_count": 0,
        "medium_count": 0,
        "low_count": 0,
        "total_vulnerabilities": 0,
        "fix_available_count": 0,
        "_cves": [],
        "_cve_seen": set(),
        "_packages": set(),
        "_ai_packages": set(),
    }


def _finalize_bucket(bucket: dict[str, Any]) -> dict[str, Any]:
    cves = list(bucket["_cves"])
    packages = sorted(bucket["_packages"])
    ai_packages = sorted(bucket["_ai_packages"])
    return {
        "uri": bucket["uri"],
        "exact_uri": bucket["exact_uri"],
        "canonical_uri": bucket["canonical_uri"],
        "critical_count": bucket["critical_count"],
        "high_count": bucket["high_count"],
        "medium_count": bucket["medium_count"],
        "low_count": bucket["low_count"],
        "total_vulnerabilities": bucket["total_vulnerabilities"],
        "fix_available_count": bucket["fix_available_count"],
        "top_cves": cves[:10],
        "packages": packages,
        "ai_packages": ai_packages,
    }


def collect_artifact_analysis(
    cfg: Any,
    token: str,
    *,
    regions: list[str] | None = None,
) -> dict[str, Any]:
    """Query Container Analysis v1 occurrences for container image CVEs and AI packages."""
    del regions  # Container Analysis occurrences API is project-scoped across all regions.
    project_ids = parse_project_ids(cfg)
    collector_errors: list[dict[str, str]] = []

    buckets: dict[str, dict[str, Any]] = {}
    occurrences_count = 0
    any_success = False
    rbac_or_api_denied = False

    for pid in project_ids:
        url = f"https://containeranalysis.googleapis.com/v1/projects/{pid}/occurrences"
        try:
            rows = gcp_get_paginated(
                url,
                token,
                list_key="occurrences",
                params={
                    "filter": 'kind="VULNERABILITY" OR kind="PACKAGE"',
                    "pageSize": 100,
                },
                max_pages=5,
            )
            any_success = True
        except GcpRestError as exc:
            if exc.status_code in (403, 404):
                rbac_or_api_denied = True
                continue
            record_collector_error(
                collector_errors,
                "gcp.artifact_analysis.occurrences",
                f"projects/{pid}",
                exc,
            )
            continue
        except Exception as exc:
            record_collector_error(
                collector_errors,
                "gcp.artifact_analysis.occurrences",
                f"projects/{pid}",
                exc,
            )
            continue

        occurrences_count += len(rows)
        for occ in rows:
            exact_uri = str(occ.get("resourceUri") or "").strip()
            if not exact_uri:
                continue
            norm_uri = normalize_image_uri(exact_uri)
            canonical = canonical_image_uri(exact_uri)
            bucket = buckets.get(norm_uri)
            if bucket is None:
                bucket = _new_image_bucket(exact_uri, norm_uri, canonical)
                buckets[norm_uri] = bucket

            kind = str(occ.get("kind") or "").upper()
            if kind == "PACKAGE":
                pkg_obj = as_dict(occ.get("package"))
                pkg_name = str(pkg_obj.get("name") or "").strip()
                if pkg_name:
                    bucket["_packages"].add(pkg_name)
                    if _is_ai_package(pkg_name):
                        bucket["_ai_packages"].add(pkg_name)
                continue

            if kind != "VULNERABILITY":
                continue

            vuln = as_dict(occ.get("vulnerability"))
            sev = str(vuln.get("effectiveSeverity") or vuln.get("severity") or "").upper()
            bucket_field = SEVERITY_BUCKETS.get(sev)
            if bucket_field:
                bucket[bucket_field] += 1
            bucket["total_vulnerabilities"] += 1

            fix_available = bool(vuln.get("fixAvailable", False))
            issues = as_list(vuln.get("packageIssue"))
            for issue in issues:
                if not isinstance(issue, dict):
                    continue
                affected_pkg = str(issue.get("affectedPackage") or "").strip()
                if affected_pkg:
                    bucket["_packages"].add(affected_pkg)
                    if _is_ai_package(affected_pkg):
                        bucket["_ai_packages"].add(affected_pkg)
                fixed_ver = as_dict(issue.get("fixedVersion"))
                if fixed_ver.get("name") or str(fixed_ver.get("kind") or "").upper() != "MAXIMUM":
                    if fixed_ver:
                        fix_available = True
            if fix_available:
                bucket["fix_available_count"] += 1

            cve_id = _extract_cve_id(occ, vuln)
            if cve_id and cve_id not in bucket["_cve_seen"]:
                bucket["_cve_seen"].add(cve_id)
                bucket["_cves"].append(cve_id)

    images = {uri: _finalize_bucket(b) for uri, b in buckets.items()}
    vulnerable_images = sorted(
        (img for img in images.values() if img["total_vulnerabilities"] > 0),
        key=lambda img: (img["critical_count"], img["high_count"], img["total_vulnerabilities"]),
        reverse=True,
    )
    critical_total = sum(img["critical_count"] for img in images.values())
    high_total = sum(img["high_count"] for img in images.values())

    if not any_success and rbac_or_api_denied:
        status = "rbac_or_api_required"
        note = (
            "Container Analysis occurrences unavailable (API disabled or missing "
            "roles/containeranalysis.occurrences.viewer)."
        )
    elif occurrences_count == 0 and not images:
        status = "empty"
        note = "Container Analysis API reachable; 0 vulnerability or package occurrences recorded."
    else:
        status = "collected"
        note = (
            f"Inspected {occurrences_count} Container Analysis occurrence(s) across "
            f"{len(images)} image(s); {len(vulnerable_images)} vulnerable."
        )

    return {
        "status": status,
        "occurrences_count": occurrences_count,
        "vulnerable_images_count": len(vulnerable_images),
        "critical_total": critical_total,
        "high_total": high_total,
        "images": images,
        "vulnerable_images": vulnerable_images,
        "note": note,
        "collector_errors": collector_errors,
    }
