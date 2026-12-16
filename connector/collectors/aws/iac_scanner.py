"""
IaC / repo cross-check for AWS (`R02` / `C01`), local files only, read-only.

Parses declared Bedrock / AgentCore / SageMaker / Managed AI / Network resources from:
- Terraform `.tf` (regex + brace matching, no HCL dependency; only depth-0 name attributes are read),
- `terraform plan -json` / `terraform show -json` output (`planned_values` / `values`),
- CloudFormation YAML/JSON and CDK synthesized templates (`cdk.out/*.template.json`).
Then compares them with live discovery and labels each live AI resource `managed`, `unmanaged` (shadow) or
`unverified` (a declaration of the same kind exists but its name cannot be resolved statically).

Only resource TYPES, names and logical ids are extracted. Attribute values (secrets, env vars, policies) are never kept.
CDK TypeScript/Python source is not parsed; run `cdk synth` and point at `cdk.out`.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

import yaml

MAX_FILES = 2000
MAX_FILE_BYTES = 8 * 1024 * 1024
SKIP_DIRS = {".git", ".terraform", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".idea"}

# Terraform resource type -> (kind, name attribute)
TF_TYPES: dict[str, tuple[str, str]] = {
    "aws_lambda_function": ("lambda_function", "function_name"),
    "aws_bedrockagent_agent": ("bedrock_agent", "agent_name"),
    "aws_bedrock_guardrail": ("bedrock_guardrail", "name"),
    "aws_bedrockagentcore_agent_runtime": ("agentcore_runtime", "agent_runtime_name"),
    "aws_bedrockagentcore_gateway": ("agentcore_gateway", "name"),
    "aws_sagemaker_endpoint": ("sagemaker_endpoint", "name"),
    "aws_sagemaker_model": ("sagemaker_model", "name"),
    "aws_sagemaker_notebook_instance": ("sagemaker_notebook", "name"),
    "aws_sagemaker_domain": ("sagemaker_domain", "domain_name"),
    "aws_sagemaker_pipeline": ("sagemaker_pipeline", "pipeline_name"),
    "aws_sagemaker_model_package_group": ("sagemaker_model_package_group", "model_package_group_name"),
    "aws_kendra_index": ("kendra_index", "name"),
    "aws_lexv2models_bot": ("lex_bot", "name"),
    "aws_qbusiness_application": ("qbusiness_application", "display_name"),
    "aws_vpc_endpoint": ("vpc_endpoint", "service_name"),
    "aws_route53_resolver_firewall_rule_group": ("dns_firewall", "name"),
    "aws_networkfirewall_firewall": ("network_firewall", "name"),
}
# CloudFormation type -> (kind, name property)
CFN_TYPES: dict[str, tuple[str, str]] = {
    "AWS::Lambda::Function": ("lambda_function", "FunctionName"),
    "AWS::Bedrock::Agent": ("bedrock_agent", "AgentName"),
    "AWS::Bedrock::Guardrail": ("bedrock_guardrail", "Name"),
    "AWS::BedrockAgentCore::Runtime": ("agentcore_runtime", "AgentRuntimeName"),
    "AWS::BedrockAgentCore::Gateway": ("agentcore_gateway", "Name"),
    "AWS::SageMaker::Endpoint": ("sagemaker_endpoint", "EndpointName"),
    "AWS::SageMaker::Model": ("sagemaker_model", "ModelName"),
    "AWS::SageMaker::NotebookInstance": ("sagemaker_notebook", "NotebookInstanceName"),
    "AWS::SageMaker::Domain": ("sagemaker_domain", "DomainName"),
    "AWS::SageMaker::Pipeline": ("sagemaker_pipeline", "PipelineName"),
    "AWS::SageMaker::ModelPackageGroup": ("sagemaker_model_package_group", "ModelPackageGroupName"),
    "AWS::Kendra::Index": ("kendra_index", "Name"),
    "AWS::Lex::Bot": ("lex_bot", "Name"),
    "AWS::QBusiness::Application": ("qbusiness_application", "DisplayName"),
    "AWS::EC2::VPCEndpoint": ("vpc_endpoint", "ServiceName"),
    "AWS::Route53Resolver::FirewallRuleGroup": ("dns_firewall", "Name"),
    "AWS::NetworkFirewall::Firewall": ("network_firewall", "FirewallName"),
}
NETWORK_KINDS = {"vpc_endpoint", "dns_firewall", "network_firewall"}


# --------------------------------------------------------------------------- parsing
def _literal(expr: str) -> str | None:
    """A statically resolvable string, else None."""
    s = expr.strip().rstrip(",")
    m = re.fullmatch(r'"((?:[^"\\]|\\.)*)"', s)
    if not m:
        return None
    val = m.group(1)
    return None if "${" in val or "%{" in val else val


def _svc_short(name: str) -> str:
    return name.rsplit(".", 1)[-1] if name else name


def _brace_delta(line: str) -> int:
    depth, in_str, esc = 0, False, False
    for ch in line:
        if esc:
            esc = False
        elif ch == "\\":
            esc = True
        elif ch == '"':
            in_str = not in_str
        elif not in_str:
            depth += (ch == "{") - (ch == "}")
    return depth


def parse_terraform(text: str, file: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    lines = text.splitlines()
    i = 0
    head = re.compile(r'^\s*resource\s+"([A-Za-z0-9_]+)"\s+"([^"]+)"\s*\{')
    while i < len(lines):
        m = head.match(lines[i])
        if not m or m.group(1) not in TF_TYPES:
            i += 1
            continue
        kind, name_attr = TF_TYPES[m.group(1)]
        depth = _brace_delta(lines[i])
        name_expr: str | None = None
        i += 1
        while i < len(lines) and depth > 0:
            line = lines[i]
            if depth == 1:
                am = re.match(rf"^\s*{re.escape(name_attr)}\s*=\s*(.+?)\s*(#.*)?$", line)
                if am:
                    name_expr = am.group(1)
            depth += _brace_delta(line)
            i += 1
        name = _literal(name_expr) if name_expr else None
        if kind == "vpc_endpoint" and name:
            name = _svc_short(name)
        elif kind == "vpc_endpoint" and name_expr:
            lit = re.search(r'"[^"]*\.([a-z0-9-]+)"\s*$', name_expr)  # "com.amazonaws.${var.region}.bedrock-runtime"
            name = lit.group(1) if lit else None
        out.append({"kind": kind, "name": name, "logical_id": m.group(2), "address": f"{m.group(1)}.{m.group(2)}", "file": file, "source": "terraform"})
    return out


def _walk_tf_json(module: dict[str, Any], file: str, out: list[dict[str, Any]]) -> None:
    for r in module.get("resources") or []:
        spec = TF_TYPES.get(str(r.get("type")))
        if not spec:
            continue
        kind, attr = spec
        val = (r.get("values") or {}).get(attr)
        name = val if isinstance(val, str) and val else None
        if kind == "vpc_endpoint" and name:
            name = _svc_short(name)
        out.append({"kind": kind, "name": name, "logical_id": r.get("name"), "address": r.get("address"), "file": file, "source": "terraform_plan"})
    for child in module.get("child_modules") or []:
        _walk_tf_json(child, file, out)


def parse_terraform_json(doc: dict[str, Any], file: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    root = (doc.get("planned_values") or doc.get("values") or {}).get("root_module")
    if isinstance(root, dict):
        _walk_tf_json(root, file, out)
    return out


class _CfnLoader(yaml.SafeLoader):
    pass


def _intrinsic(loader: yaml.SafeLoader, suffix: str, node: yaml.Node) -> dict[str, str]:
    return {"__intrinsic__": suffix}


_CfnLoader.add_multi_constructor("!", _intrinsic)


def parse_cloudformation(doc: dict[str, Any], file: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for logical_id, res in (doc.get("Resources") or {}).items():
        spec = CFN_TYPES.get(str((res or {}).get("Type")))
        if not spec:
            continue
        kind, prop = spec
        val = ((res or {}).get("Properties") or {}).get(prop)
        name = val if isinstance(val, str) and val and "${" not in val else None
        if kind == "vpc_endpoint" and name:
            name = _svc_short(name)
        out.append({"kind": kind, "name": name, "logical_id": logical_id, "address": logical_id, "file": file, "source": "cloudformation"})
    return out


def scan_paths(paths: tuple[str, ...] | list[str]) -> dict[str, Any]:
    """Parse all supported IaC under `paths`. Returns {declared, files_scanned, parse_errors, paths}."""
    declared: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []
    count = 0
    files: list[Path] = []
    for p in paths:
        root = Path(p)
        if root.is_file():
            files.append(root)
        elif root.is_dir():
            for dirpath, dirnames, filenames in os.walk(root):  # followlinks=False: symlinks are not traversed
                dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
                files += [Path(dirpath) / f for f in filenames if f.endswith((".tf", ".yaml", ".yml", ".json", ".template"))]
        else:
            errors.append({"file": str(p), "error": "path_not_found"})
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
            elif f.suffix == ".json" or text.lstrip().startswith("{"):
                doc = json.loads(text)
                if isinstance(doc, dict) and ("planned_values" in doc or "values" in doc):
                    declared += parse_terraform_json(doc, str(f))
                elif isinstance(doc, dict) and "Resources" in doc:
                    declared += parse_cloudformation(doc, str(f))
            else:
                doc = yaml.load(text, Loader=_CfnLoader)  # noqa: S506 (SafeLoader subclass)
                if isinstance(doc, dict) and "Resources" in doc:
                    declared += parse_cloudformation(doc, str(f))
        except (ValueError, yaml.YAMLError) as exc:
            errors.append({"file": str(f), "error": f"parse_error:{type(exc).__name__}"})
    return {"declared": declared, "files_scanned": count, "parse_errors": errors, "paths": [str(p) for p in paths]}


# --------------------------------------------------------------------------- live side + cross-check
def live_items(aws_data: dict[str, Any], classified: dict[str, Any]) -> list[dict[str, Any]]:
    """Live AI-relevant resources normalised to IaC kinds."""
    inv = aws_data.get("inventory") or {}
    items: list[dict[str, Any]] = []
    cand_by_key = {(c["service"], c["resource_type"], str(c["name"]), str(c.get("account_id") or "")): c for c in aws_data.get("candidates") or []}

    def add(kind: str, name: Any, res: dict[str, Any], *, svc: str = "", rtype: str = "") -> None:
        if not name:
            return
        acct = str(res.get("account_id") or aws_data.get("account_id") or "")
        c = cand_by_key.get((svc, rtype, str(name), acct)) or cand_by_key.get((svc, rtype, str(name), ""))
        items.append({"kind": kind, "name": str(name), "arn": str(res.get("arn") or ""), "region": str(res.get("region") or ""), "account_id": acct,
                      "tags": res.get("tags") or {}, "workload_id": c["workload_id"] if c else None})

    for f in inv.get("lambda", []):
        label = str((classified.get(next((c["workload_id"] for c in aws_data.get("candidates", []) if c["service"] == "lambda" and c["name"] == f.get("name")), ""), {}) or {}).get("classification") or "")
        if label and label not in ("unknown", "non_ai"):  # only AI-classified functions count as AI assets
            add("lambda_function", f.get("name"), f, svc="lambda", rtype="function")
    br, sg, ac = inv.get("bedrock") or {}, inv.get("sagemaker") or {}, inv.get("agentcore") or {}
    for a in br.get("agents", []):
        add("bedrock_agent", a.get("name"), a, svc="bedrock", rtype="agent")
    for g in br.get("guardrails", []):
        add("bedrock_guardrail", g.get("name"), g)
    for r in ac.get("runtimes", []):
        add("agentcore_runtime", r.get("name"), r, svc="agentcore", rtype="runtime")
    for g in ac.get("gateways", []):
        add("agentcore_gateway", g.get("name"), g, svc="agentcore", rtype="gateway")
    for e in sg.get("endpoints", []):
        add("sagemaker_endpoint", e.get("name"), e, svc="sagemaker", rtype="endpoint")
    for n in sg.get("notebooks", []):
        add("sagemaker_notebook", n.get("name"), n, svc="sagemaker", rtype="notebook_instance")
    for m in sg.get("models", []):
        add("sagemaker_model", m.get("name"), m)
    for d in sg.get("domains", []):
        add("sagemaker_domain", d.get("name"), d)
    for p in sg.get("pipelines", []):
        add("sagemaker_pipeline", p.get("name"), p)
    for g in sg.get("model_package_groups", []):
        add("sagemaker_model_package_group", g.get("name"), g)
    for m in inv.get("managed_ai") or []:
        if m.get("service") == "kendra":
            add("kendra_index", m.get("name"), m, svc="managed_ai", rtype="service")
        if m.get("service") == "lex":
            add("lex_bot", m.get("name"), m, svc="managed_ai", rtype="service")
    for q in (inv.get("amazon_q") or {}).get("applications", []):
        add("qbusiness_application", q.get("name"), q, svc="qbusiness", rtype="application")
    ctrl = (aws_data.get("network") or {}).get("controls") or {}
    for e in ctrl.get("vpc_endpoints", []):
        if e.get("ai_service") and e.get("type") == "Interface":
            add("vpc_endpoint", _svc_short(str(e.get("service_name") or "")), {**e, "arn": e.get("id")})
    for g in ctrl.get("dns_firewall", []):
        add("dns_firewall", g.get("name"), g)
    return items


def cross_check(aws_data: dict[str, Any], scan: dict[str, Any]) -> dict[str, Any]:
    declared: list[dict[str, Any]] = scan["declared"]
    by_kind: dict[str, list[dict[str, Any]]] = {}
    for d in declared:
        by_kind.setdefault(d["kind"], []).append(d)
    live = live_items(aws_data, aws_data.get("classified") or {})
    managed: list[dict[str, Any]] = []
    unmanaged: list[dict[str, Any]] = []
    unverified: list[dict[str, Any]] = []
    status_by_wl: dict[str, str] = {}
    matched_decl: set[int] = set()
    for item in live:
        decls = by_kind.get(item["kind"], [])
        hit = next((d for d in decls if d["name"] and d["name"] == item["name"]), None)
        if hit is None:
            logical = str((item["tags"] or {}).get("aws:cloudformation:logical-id") or "")
            hit = next((d for d in decls if logical and d.get("logical_id") == logical), None)
        if hit is not None:
            matched_decl.add(id(hit))
            row = {**item, "status": "managed", "declared_in": hit["file"], "address": hit["address"]}
            managed.append(row)
        elif any(d["name"] is None for d in decls):
            row = {**item, "status": "unverified", "reason": "A declaration of this kind exists but its name is not statically resolvable (variable/intrinsic)."}
            unverified.append(row)
        else:
            row = {**item, "status": "unmanaged", "reason": "No IaC declaration of this kind and name was found in the scanned paths."}
            unmanaged.append(row)
        if row.get("workload_id"):
            status_by_wl[row["workload_id"]] = row["status"]
    perm_services = {str(p.get("service")) for p in aws_data.get("permission_errors") or []}
    live_keys = {(x["kind"], x["name"]) for x in live}
    not_deployed = [
        {**{k: d[k] for k in ("kind", "name", "address", "file", "source")},
         "note": "Declared but not found live (other account/region, not yet applied, or its service was not readable)."}
        for d in declared if d["name"] and id(d) not in matched_decl and (d["kind"], d["name"]) not in live_keys
    ]
    return {
        "enabled": True, "paths": scan["paths"], "files_scanned": scan["files_scanned"], "parse_errors": scan["parse_errors"],
        "declared_count": len(declared), "managed": managed, "unmanaged": unmanaged, "unverified": unverified,
        "declared_not_deployed": not_deployed, "status_by_workload": status_by_wl,
        "coverage_note": ("Some AWS services were not readable; absence of a live resource is not proven." if perm_services else ""),
    }


def run_iac_cross_check(aws_data: dict[str, Any], paths: tuple[str, ...] | list[str]) -> dict[str, Any]:
    return cross_check(aws_data, scan_paths(paths))
