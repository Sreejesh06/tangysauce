"""
GCP IaC / repo cross-check (R02), local files only, read-only.

Declared AI/serverless resources are read from Terraform `.tf` and `terraform show -json` output:
`google_vertex_ai_*`, `google_discovery_engine_*`, `google_cloud_run_v2_service`, `google_cloudfunctions2_function`.
Only resource type, logical id and the NAME attribute are extracted (never labels, env, IAM or any other value).
Each live AI resource is then `managed`, `unmanaged` (shadow) or `unverified` (a same-kind declaration exists whose name is not
statically resolvable). Reuses the HCL helpers of `collectors/aws/iac_scanner.py`.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

from collectors.aws.iac_scanner import MAX_FILE_BYTES, MAX_FILES, SKIP_DIRS, _brace_delta, _literal

# Terraform type -> (kind, name attribute)
TF_TYPES: dict[str, tuple[str, str]] = {
    "google_vertex_ai_endpoint": ("vertex_endpoint", "display_name"),
    "google_vertex_ai_index": ("vertex_index", "display_name"),
    "google_vertex_ai_index_endpoint": ("vertex_index_endpoint", "display_name"),
    "google_vertex_ai_reasoning_engine": ("vertex_reasoning_engine", "display_name"),
    "google_discovery_engine_search_engine": ("discovery_engine", "display_name"),
    "google_discovery_engine_chat_engine": ("discovery_engine", "display_name"),
    "google_discovery_engine_data_store": ("discovery_data_store", "display_name"),
    "google_cloud_run_v2_service": ("cloud_run_service", "name"),
    "google_cloudfunctions2_function": ("cloud_function", "name"),
}


def parse_terraform(text: str, file: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    lines = text.splitlines()
    head = re.compile(r'^\s*resource\s+"([A-Za-z0-9_]+)"\s+"([^"]+)"\s*\{')
    i = 0
    while i < len(lines):
        m = head.match(lines[i])
        if not m or m.group(1) not in TF_TYPES:
            i += 1
            continue
        kind, attr = TF_TYPES[m.group(1)]
        depth, name_expr = _brace_delta(lines[i]), None
        i += 1
        while i < len(lines) and depth > 0:
            if depth == 1:
                am = re.match(rf"^\s*{re.escape(attr)}\s*=\s*(.+?)\s*(#.*)?$", lines[i])
                if am:
                    name_expr = am.group(1)
            depth += _brace_delta(lines[i])
            i += 1
        out.append({"kind": kind, "name": _literal(name_expr) if name_expr else None, "logical_id": m.group(2),
                    "address": f"{m.group(1)}.{m.group(2)}", "file": file, "source": "terraform"})
    return out


def _walk_plan(module: dict[str, Any], file: str, out: list[dict[str, Any]]) -> None:
    for r in module.get("resources") or []:
        spec = TF_TYPES.get(str(r.get("type")))
        if spec:
            val = (r.get("values") or {}).get(spec[1])
            out.append({"kind": spec[0], "name": val if isinstance(val, str) and val else None, "logical_id": r.get("name"),
                        "address": r.get("address"), "file": file, "source": "terraform_plan"})
    for child in module.get("child_modules") or []:
        _walk_plan(child, file, out)


def parse_terraform_json(doc: dict[str, Any], file: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    root = (doc.get("planned_values") or doc.get("values") or {}).get("root_module")
    if isinstance(root, dict):
        _walk_plan(root, file, out)
    return out


def scan_paths(paths: tuple[str, ...] | list[str]) -> dict[str, Any]:
    declared: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []
    files: list[Path] = []
    for p in paths:
        root = Path(p)
        if root.is_file():
            files.append(root)
        elif root.is_dir():
            for dirpath, dirnames, filenames in os.walk(root):
                dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
                files += [Path(dirpath) / f for f in filenames if f.endswith((".tf", ".json"))]
        else:
            errors.append({"file": str(p), "error": "path_not_found"})
    count = 0
    for f in files:
        if count >= MAX_FILES:
            errors.append({"file": str(f), "error": "file_cap_reached"})
            break
        try:
            if f.is_symlink() or f.stat().st_size > MAX_FILE_BYTES:
                continue
            text = f.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            errors.append({"file": str(f), "error": type(exc).__name__})
            continue
        count += 1
        try:
            if f.suffix == ".tf":
                declared += parse_terraform(text, str(f))
            else:
                doc = json.loads(text)
                if isinstance(doc, dict) and ("planned_values" in doc or "values" in doc):
                    declared += parse_terraform_json(doc, str(f))
        except ValueError as exc:
            errors.append({"file": str(f), "error": f"parse_error:{type(exc).__name__}"})
    return {"declared": declared, "files_scanned": count, "parse_errors": errors, "paths": [str(p) for p in paths]}


def live_items(gcp_data: dict[str, Any]) -> list[dict[str, Any]]:
    v, de, sv = gcp_data.get("vertex") or {}, gcp_data.get("discovery_engine") or {}, gcp_data.get("serverless") or {}
    items: list[dict[str, Any]] = []

    def add(kind: str, rows: Any, name_key: str = "name") -> None:
        for r in rows or []:
            if r.get(name_key):
                items.append({"kind": kind, "name": str(r[name_key]), "id": str(r.get("id") or ""), "project_id": str(r.get("project_id") or ""), "labels": r.get("labels") or {}})

    add("vertex_endpoint", v.get("endpoints"))
    add("vertex_reasoning_engine", v.get("reasoning_engines"))
    add("discovery_engine", de.get("engines"))
    add("discovery_data_store", de.get("data_stores"))
    add("cloud_run_service", sv.get("cloud_run_services"))
    add("cloud_function", sv.get("cloud_functions"))
    return items


def cross_check(gcp_data: dict[str, Any], scan: dict[str, Any]) -> dict[str, Any]:
    declared: list[dict[str, Any]] = scan["declared"]
    by_kind: dict[str, list[dict[str, Any]]] = {}
    for d in declared:
        by_kind.setdefault(d["kind"], []).append(d)
    live = live_items(gcp_data)
    managed: list[dict[str, Any]] = []
    unmanaged: list[dict[str, Any]] = []
    unverified: list[dict[str, Any]] = []
    status_by_id: dict[str, str] = {}
    matched: set[int] = set()
    for it in live:
        decls = by_kind.get(it["kind"], [])
        hit = next((d for d in decls if d["name"] and d["name"] == it["name"]), None)
        if hit is not None:
            matched.add(id(hit))
            row = {**it, "status": "managed", "declared_in": hit["file"], "address": hit["address"]}
            managed.append(row)
        elif any(d["name"] is None for d in decls):
            row = {**it, "status": "unverified", "reason": "A declaration of this kind exists but its name is not statically resolvable."}
            unverified.append(row)
        else:
            row = {**it, "status": "unmanaged", "reason": "No IaC declaration of this kind and name was found in the scanned paths."}
            unmanaged.append(row)
        if it["id"]:
            status_by_id[it["id"]] = row["status"]
    live_keys = {(x["kind"], x["name"]) for x in live}
    not_deployed = [{**{k: d[k] for k in ("kind", "name", "address", "file", "source")}, "note": "Declared but not found live (not applied yet, other project, or the API was not readable)."}
                    for d in declared if d["name"] and id(d) not in matched and (d["kind"], d["name"]) not in live_keys]
    return {"enabled": True, "paths": scan["paths"], "files_scanned": scan["files_scanned"], "parse_errors": scan["parse_errors"], "declared_count": len(declared),
            "managed": managed, "unmanaged": unmanaged, "unverified": unverified, "declared_not_deployed": not_deployed, "status_by_resource": status_by_id}


def run_iac_cross_check(gcp_data: dict[str, Any], paths: tuple[str, ...] | list[str]) -> dict[str, Any]:
    return cross_check(gcp_data, scan_paths(paths))
