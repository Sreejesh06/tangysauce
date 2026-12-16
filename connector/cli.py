"""
Command-Line Interface for Azure AI-SPM (`aispm` / `azure-aispm`).

Supports onboarding (`init`), Reader RBAC proof (`verify-identity`), CI/CD posture
benchmarking (`scan --fail-on CRITICAL`), and serving the local dashboard (`serve`).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import threading
import webbrowser
from pathlib import Path

_PKG_DIR = str(Path(__file__).resolve().parent)
if _PKG_DIR not in sys.path:
    sys.path.insert(0, _PKG_DIR)

if __package__:
    from . import __version__
else:
    from __init__ import __version__

import auth_verifier  # noqa: E402
import config  # noqa: E402
import demo_replay  # noqa: E402
import gcp_auth_verifier  # noqa: E402
import gcp_config  # noqa: E402
import main as main_mod  # noqa: E402
from aibom import build_cyclonedx_aibom  # noqa: E402
from analyzer.drift_tracker import compare_posture_snapshots  # noqa: E402
from models import IdentityVerification, PostureSummary  # noqa: E402
from normalizer import build_capabilities_report, build_passports, normalize_posture  # noqa: E402
from provider_contract import GCPProviderAdapter  # noqa: E402
from registry import FAIL_ON_THRESHOLDS  # noqa: E402
from registry_store import AIRegistryStore  # noqa: E402

# `--platform gcp` runs the single-project GCP adapter (provider_contract.GCPProviderAdapter);
# the default path is the multi-cloud scan in main.py (`--cloud azure|gcp|aws|all`).
_live_gcp_posture: PostureSummary | None = None
_last_gcp_data: dict | None = None


def _execute_gcp_live_scan() -> PostureSummary:
    global _live_gcp_posture, _last_gcp_data
    cfg = gcp_config.GCPConnectorConfig.from_env()
    adapter = GCPProviderAdapter()
    identity = adapter.verify_identity(cfg)
    cp_data, app_logs, net_flows = adapter.collect(cfg)
    _last_gcp_data = cp_data
    workloads = adapter.correlate(cp_data, app_logs, net_flows)
    summary = adapter.build_summary(cfg, identity, workloads, arm_data=cp_data)
    _live_gcp_posture = summary
    return summary


def _load_or_scan_gcp() -> PostureSummary:
    if _live_gcp_posture is not None:
        return _live_gcp_posture
    return _execute_gcp_live_scan()



def _apply_cli_runtime_flags(args: argparse.Namespace) -> None:
    _apply_env_file(getattr(args, "env_file", None))
    if getattr(args, "demo", False):
        os.environ["AISPM_DEMO_MODE"] = "1"
        demo_replay.set_demo_mode(True)
    if getattr(args, "demo_aws", False):
        os.environ["AISPM_DEMO_INCLUDE_AWS"] = "1"


def _apply_env_file(env_file: str | None) -> None:
    if env_file:
        os.environ["AISPM_ENV_FILE"] = str(Path(env_file))


def _failing_framework_ids(workload) -> str:
    ids: list[str] = []
    seen: set[str] = set()
    for finding in workload.findings:
        if finding.passed:
            continue
        for cid in (*finding.owasp_agentic, *finding.owasp_llm, *finding.mitre_atlas):
            if cid not in seen:
                seen.add(cid)
                ids.append(cid)
    return ", ".join(ids) if ids else "-"


def _format_scan_table(summary, *, platform: str = "azure") -> str:
    is_gcp_platform = platform == "gcp"
    clouds_label = ",".join(getattr(summary, "clouds_scanned", None) or ["azure"])
    header_title = (
        f"GCP AI-SPM Posture Scan — {summary.resource_group} ({summary.location})"
        if is_gcp_platform
        else f"Multi-Cloud AI-SPM Posture Scan [{clouds_label}] — {summary.resource_group} ({summary.location})"
    )
    lines = [
        header_title,
        (
            f"Org Risk Score: {summary.org_risk_score}/100 | "
            f"Workloads: {summary.total_workloads} | "
            f"Shadow: {summary.shadow_count} | "
            f"Agents: {summary.agent_count} (Multi-Agent: {summary.multi_agent_count}) | "
            f"Safe: {summary.safe_count} | Risky: {summary.risky_count}"
        ),
        (
            f"24h Tokens: {summary.total_tokens_24h:,} | "
            f"External Egress: {summary.external_egress_bytes_24h:,} B | "
            f"Reader SP Verified: {summary.identity.is_least_privilege_reader}"
        ),
        "",
    ]

    headers = ("Cloud", "Workload", "Risk", "Score", "Kind", "Discovery Sources", "Failing OWASP / MITRE")
    rows = [
        (
            "gcp" if is_gcp_platform else getattr(w, "cloud", "azure"),
            w.name,
            w.risk_level,
            str(w.risk_score),
            w.workload_kind,
            ", ".join(w.discovery_sources) or "-",
            _failing_framework_ids(w),
        )
        for w in summary.workloads
    ]

    widths = [len(h) for h in headers]
    for row in rows:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], len(cell))

    fmt = "  ".join(f"{{:<{w}}}" for w in widths)
    lines.append(fmt.format(*headers))
    lines.append(fmt.format(*("-" * w for w in widths)))
    for row in rows:
        lines.append(fmt.format(*row))
    return "\n".join(lines)


def _cmd_init(args: argparse.Namespace) -> int:
    platform = getattr(args, "platform", "azure")
    env_path = Path(args.env_file)
    if env_path.exists() and not args.force:
        print(
            f"Error: {env_path} already exists. Pass --force to overwrite.",
            file=sys.stderr,
        )
        return 1

    if platform == "gcp":
        project_id = (getattr(args, "project_id", "") or "").strip()
        scope_proj = project_id or "<PROJECT_ID>"
        template = "\n".join(
            [
                f"GCP_PROJECT_ID={project_id}",
                "GCP_LOCATIONS=us-central1",
                "GCP_SCOPE_MODE=project",
                "GCP_CREDENTIALS_PATH=",
                "GCP_USE_GCLOUD_AUTH=false",
                "",
            ]
        )
        env_path.parent.mkdir(parents=True, exist_ok=True)
        env_path.write_text(template, encoding="utf-8")
        print(f"Wrote starter GCP connector environment file to {env_path}")
        print("Grant least-privilege Read-Only IAM roles to your scanner Service Account with:")
        print(
            f'gcloud projects add-iam-policy-binding {scope_proj} '
            '--member="serviceAccount:aispm-readonly@<PROJECT_ID>.iam.gserviceaccount.com" '
            '--role="roles/viewer"'
        )
        print(
            f'gcloud projects add-iam-policy-binding {scope_proj} '
            '--member="serviceAccount:aispm-readonly@<PROJECT_ID>.iam.gserviceaccount.com" '
            '--role="roles/cloudasset.viewer"'
        )
        return 0

    sub_id = (args.subscription_id or "").strip()
    scope_sub = sub_id or "<SUB_ID>"
    template = "\n".join(
        [
            "CONNECTOR_TENANT_ID=",
            "CONNECTOR_CLIENT_ID=",
            "CONNECTOR_CLIENT_SECRET=",
            f"CONNECTOR_SUBSCRIPTION_ID={sub_id}",
            "AZURE_RESOURCE_GROUP=rg-aispm-demo",
            "AZURE_LOCATION=uaenorth",
            "",
        ]
    )
    env_path.parent.mkdir(parents=True, exist_ok=True)
    env_path.write_text(template, encoding="utf-8")

    print(f"Wrote starter connector environment file to {env_path}")
    print("Create a dedicated Read-Only Service Principal with:")
    print(
        f'az ad sp create-for-rbac --name "aispm-readonly-connector" --role "Reader" --scopes "/subscriptions/{scope_sub}"'
    )
    return 0


def _cmd_verify_identity(args: argparse.Namespace) -> int:
    _apply_cli_runtime_flags(args)
    platform = getattr(args, "platform", "azure")
    if platform == "gcp":
        try:
            cfg = gcp_config.GCPConnectorConfig.from_env()
        except KeyError as exc:
            print(
                f"Error: Missing required GCP environment variable {exc}. Run `aispm init --platform gcp` or set GCP_*.",
                file=sys.stderr,
            )
            return 1
        identity = gcp_auth_verifier.verify_gcp_readonly_access(cfg)
        if args.json:
            print(identity.model_dump_json(indent=2))
        else:
            roles = ", ".join(r.get("role_name", "") for r in identity.assigned_roles) or "none"
            print(f"Caller / Client ID      : {identity.client_id}")
            print(f"Project ID              : {identity.subscription_id}")
            print(f"Assigned Roles          : {roles}")
            print(f"Permissions             : {', '.join(identity.actions) or 'none'}")
            print(f"DataActions             : {', '.join(identity.data_actions) or '[]'}")
            print(f"Least-Privilege Reader  : {identity.is_least_privilege_reader}")
            if identity.control_vs_data_plane_note:
                print(f"Note                    : {identity.control_vs_data_plane_note}")
        return 0 if identity.is_least_privilege_reader else 1

    cloud = getattr(args, "cloud", "azure") or "azure"
    if demo_replay.is_demo_mode() and cloud == "aws":
        aws_demo = demo_replay.get_demo_aws_identity()
        print(json.dumps(aws_demo, indent=2) if args.json else f"[AWS]   Account                 : {aws_demo.get('account_id', '')}")
        return 0 if aws_demo.get("is_least_privilege_reader") else 1
    if demo_replay.is_demo_mode():
        identity = demo_replay.get_demo_identity()
        if args.json:
            print(identity.model_dump_json(indent=2))
        else:
            print(f"Client ID               : {identity.client_id}")
            print(f"Least-Privilege Reader  : {identity.is_least_privilege_reader}")
        return 0 if identity.is_least_privilege_reader else 1

    az_identity = None
    gcp_identity = None
    aws_identity = None

    if cloud in ("azure", "all"):
        try:
            cfg = config.ConnectorConfig.from_env()
        except KeyError as exc:
            print(
                f"Error: Missing required environment variable {exc}. Run `aispm init` or set CONNECTOR_*.",
                file=sys.stderr,
            )
            return 1
        az_identity = auth_verifier.verify_reader_only_access(cfg)

    if cloud in ("gcp", "all"):
        try:
            gcp_cfg = config.GCPConfig.from_env()
        except KeyError as exc:
            print(
                f"Error: Missing required GCP environment variable {exc}. Set GCP_PROJECT_IDS.",
                file=sys.stderr,
            )
            return 1
        gcp_mod = main_mod._load_gcp_collector()
        gcp_identity = gcp_mod.verify_gcp_reader_access(gcp_cfg)

    if cloud == "aws" or (cloud == "all" and config.is_aws_configured()):
        try:
            aws_cfg = config.AWSConfig.from_env()
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
        aws_identity = main_mod._load_aws_collector().verify_aws_reader_access(aws_cfg)

    if args.json:
        if cloud == "azure" and az_identity is not None:
            print(az_identity.model_dump_json(indent=2))
        elif cloud == "gcp" and gcp_identity is not None:
            print(json.dumps(gcp_identity, indent=2))
        elif cloud == "aws" and aws_identity is not None:
            print(json.dumps(aws_identity, indent=2))
        else:
            print(
                json.dumps(
                    {
                        "azure": az_identity.model_dump() if az_identity else None,
                        "gcp": gcp_identity,
                        "aws": aws_identity,
                    },
                    indent=2,
                )
            )
    else:
        if az_identity is not None:
            roles = ", ".join(r.get("role_name", "") for r in az_identity.assigned_roles) or "none"
            print(f"[Azure] Client ID               : {az_identity.client_id}")
            print(f"[Azure] Principal Object ID     : {az_identity.principal_object_id}")
            print(f"[Azure] Subscription ID         : {az_identity.subscription_id}")
            print(f"[Azure] Credential Type         : {az_identity.credential_type}")
            if az_identity.secret_expires_at:
                rem = (
                    f" ({az_identity.secret_days_remaining}d remaining)"
                    if az_identity.secret_days_remaining is not None
                    else ""
                )
                print(f"[Azure] Secret Expires          : {az_identity.secret_expires_at}{rem}")
            print(f"[Azure] Assigned Roles          : {roles}")
            print(f"[Azure] Actions                 : {', '.join(az_identity.actions) or 'none'}")
            print(f"[Azure] DataActions             : {', '.join(az_identity.data_actions) or '[]'}")
            print(f"[Azure] Least-Privilege Reader  : {az_identity.is_least_privilege_reader}")
            if az_identity.control_vs_data_plane_note:
                print(f"[Azure] Note                    : {az_identity.control_vs_data_plane_note}")
            print(f"[Azure] Recommendation          : {az_identity.recommended_auth_note}")

        if gcp_identity is not None:
            print(f"[GCP]   Auth Mode               : {gcp_identity.get('auth_mode', '')}")
            print(f"[GCP]   Reader SA               : {gcp_identity.get('reader_sa', '')}")
            print(f"[GCP]   WIF Audience            : {gcp_identity.get('wif_audience', '')}")
            print(f"[GCP]   Assigned Roles          : {', '.join(str(r.get('role', r)) if isinstance(r, dict) else str(r) for r in (gcp_identity.get('assigned_roles') or [])) or 'none'}")
            print(f"[GCP]   Zero Write Verified     : {gcp_identity.get('zero_write_permissions_verified')}")
            print(f"[GCP]   User-Managed SA Keys    : {gcp_identity.get('user_managed_sa_keys_count')}")
            print(f"[GCP]   Least-Privilege Reader  : {gcp_identity.get('is_least_privilege_reader')}")
            if gcp_identity.get("warning"):
                print(f"[GCP]   Warning                 : {gcp_identity['warning']}")
            if gcp_identity.get("note"):
                print(f"[GCP]   Note                    : {gcp_identity['note']}")

        if aws_identity is not None:
            print(f"[AWS]   Account                 : {aws_identity.get('account_id', '')}")
            print(f"[AWS]   Caller ARN              : {aws_identity.get('caller_arn', '')}")
            print(f"[AWS]   Credential Type         : {aws_identity.get('credential_type', '')}")
            print(f"[AWS]   Regions                 : {', '.join(aws_identity.get('regions') or [])}")
            print(f"[AWS]   Zero Write Verified     : {aws_identity.get('zero_write_permissions_verified')}")
            print(f"[AWS]   Privileged Policies     : {', '.join(aws_identity.get('privileged_policies') or []) or 'none'}")
            for pe in aws_identity.get("permission_errors") or []:
                print(f"[AWS]   Permission Error        : {pe.get('service')}: {pe.get('error_code')}")
            print(f"[AWS]   Least-Privilege Reader  : {aws_identity.get('is_least_privilege_reader')}")
            if aws_identity.get("warning"):
                print(f"[AWS]   Warning                 : {aws_identity['warning']}")
            if aws_identity.get("note"):
                print(f"[AWS]   Note                    : {aws_identity['note']}")

    az_ok = az_identity.is_least_privilege_reader if az_identity is not None else True
    gcp_ok = bool(gcp_identity.get("is_least_privilege_reader")) if gcp_identity is not None else True
    aws_ok = bool(aws_identity.get("is_least_privilege_reader")) if aws_identity is not None else True
    return 0 if (az_ok and gcp_ok and aws_ok) else 1


def _cmd_scan(args: argparse.Namespace) -> int:
    _apply_cli_runtime_flags(args)
    platform = getattr(args, "platform", "azure")
    cloud_arg = getattr(args, "cloud", None)
    if platform == "gcp":
        try:
            summary = _execute_gcp_live_scan()
        except (KeyError, RuntimeError) as exc:
            print(
                f"Error: Missing or invalid configuration ({exc}). Run `aispm init --platform gcp` or set GCP_*.",
                file=sys.stderr,
            )
            return 1
        return _emit_scan(args, summary, platform)
    try:
        summary = (
            main_mod.execute_live_scan(cloud=cloud_arg)
            if cloud_arg is not None
            else main_mod.execute_live_scan()
        )
    except KeyError as exc:
        print(
            f"Error: Missing required environment variable {exc}. Run `aispm init` or set CONNECTOR_* / GCP_* / AWS_*.",
            file=sys.stderr,
        )
        return 1
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    return _emit_scan(args, summary, platform)


def _emit_scan(args: argparse.Namespace, summary: PostureSummary, platform: str) -> int:
    payload_json = summary.model_dump_json(indent=2)
    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(payload_json + "\n", encoding="utf-8")

    if args.format == "json":
        print(payload_json)
    else:
        print(_format_scan_table(summary, platform=platform))

    threshold = FAIL_ON_THRESHOLDS[args.fail_on]
    if threshold is not None and any(w.risk_score >= threshold for w in summary.workloads):
        return 2
    return 0


def _cmd_serve(args: argparse.Namespace) -> int:
    _apply_cli_runtime_flags(args)
    platform = getattr(args, "platform", "azure")
    os.environ["AISPM_PLATFORM"] = "gcp" if platform == "gcp" else "azure"
    import uvicorn

    if demo_replay.is_demo_mode():
        print(
            f"Starting Azure AI-SPM Studio in DEMO REPLAY mode ($0.00/day · {demo_replay.DEMO_SOURCE_LABEL})...",
            flush=True,
        )

    if args.open_browser:
        url = f"http://{args.host}:{args.port}"
        timer = threading.Timer(1.0, webbrowser.open, args=[url])
        timer.daemon = True
        timer.start()

    uvicorn.run(main_mod.app, host=args.host, port=args.port)
    return 0


def _cmd_export(args: argparse.Namespace) -> int:
    _apply_cli_runtime_flags(args)
    platform = getattr(args, "platform", "azure")
    if platform == "gcp":
        try:
            summary = _load_or_scan_gcp()
        except (KeyError, RuntimeError) as exc:
            print(
                f"Error: Missing or invalid GCP configuration ({exc}). Run `aispm init --platform gcp` or set GCP_*.",
                file=sys.stderr,
            )
            return 1
        drift = compare_posture_snapshots(summary, None)
        reg_store = AIRegistryStore()
        registry_records = reg_store.reconcile_posture(summary)
        assets = normalize_posture(
            summary,
            drift=drift,
            registry_records=registry_records,
            arm_data=_last_gcp_data,
            platform="gcp",
        )
        passports = build_passports(summary, assets, registry_records=registry_records)
    else:
        try:
            summary = main_mod.load_or_scan()
        except KeyError as exc:
            print(
                f"Error: Missing required environment variable {exc}. Run `aispm init` or set CONNECTOR_*.",
                file=sys.stderr,
            )
            return 1
        _, registry_records, assets, passports = main_mod._build_normalized_context(summary)

    if args.kind == "assets":
        payload = [a.model_dump() for a in assets]
    elif args.kind == "passports":
        payload = [p.model_dump() for p in passports]
    elif args.kind == "aibom":
        payload = build_cyclonedx_aibom(summary, assets, passports)
    else:
        payload = main_mod._format_registry_response(registry_records)

    payload_json = json.dumps(payload, indent=2)
    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(payload_json + "\n", encoding="utf-8")

    print(payload_json)
    return 0


def _unconfigured_summary(platform: str) -> PostureSummary:
    return PostureSummary(
        scanned_at="",
        subscription_id="unconfigured",
        resource_group="unconfigured",
        location="us-central1" if platform == "gcp" else "uaenorth",
        identity=IdentityVerification(
            client_id="unconfigured",
            principal_object_id="unconfigured",
            subscription_id="unconfigured",
            is_least_privilege_reader=False,
            control_vs_data_plane_note="No live credentials configured; showing connector capabilities.",
        ),
        org_risk_score=0,
        total_workloads=0,
        native_count=0,
        shadow_count=0,
        agent_count=0,
        multi_agent_count=0,
        safe_count=0,
        risky_count=0,
        total_tokens_24h=0,
        external_egress_bytes_24h=0,
        workloads=[],
    )


def _cmd_capabilities(args: argparse.Namespace) -> int:
    _apply_cli_runtime_flags(args)
    platform = getattr(args, "platform", "azure")
    if platform == "gcp":
        try:
            summary = _load_or_scan_gcp()
            platform_data = _last_gcp_data
        except Exception:
            summary = _unconfigured_summary("gcp")
            platform_data = {"platform": "gcp"}
        report = build_capabilities_report(summary, arm_data=platform_data, platform="gcp")
    else:
        # Without credentials, still describe the connector (identity marked unconfigured).
        try:
            summary = main_mod.load_or_scan()
            platform_data = None if demo_replay.is_demo_mode() else main_mod._last_arm_data
        except Exception:
            summary = _unconfigured_summary("azure")
            platform_data = None
        report = build_capabilities_report(summary, arm_data=platform_data, platform="azure")

    if args.json:
        print(report.model_dump_json(indent=2))
    else:
        surface_heading = "GCP Surfaces Covered    :" if report.platform == "gcp" else "Azure Surfaces Covered  :"
        print(f"Connector Version       : {report.connector_version}")
        print(f"Platform                : {report.platform}")
        print(
            f"Reader SP Verified      : {report.identity_posture.get('is_least_privilege_reader')}"
        )
        print(
            f"Supported Methods ({len(report.supported_methods)})  : "
            + ", ".join(m["code"] for m in report.supported_methods)
        )
        print(surface_heading)
        for surf in report.azure_surfaces_covered:
            state = "active" if surf.get("active_in_scan") else "ready"
            print(f"  - {surf['surface']} [{state}]")
        print(f"Framework Pieces ({len(report.framework_pieces)})   :")
        for piece in report.framework_pieces:
            print(f"  - {piece['id']}: {piece['name']}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="aispm",
        description="Read-Only Multi-Cloud AI-SPM & Agentic Runtime Governance Connector CLI",
    )
    parser.add_argument(
        "--version",
        "-V",
        action="store_true",
        help="Print package version and exit",
    )
    default_platform = "gcp" if os.getenv("AISPM_PLATFORM", "").strip().lower() == "gcp" else "azure"
    parser.add_argument(
        "--platform",
        choices=["azure", "gcp"],
        default=default_platform,
        help="Provider adapter: azure (multi-cloud scan, see --cloud) or gcp (single-project GCP adapter)",
    )

    subparsers = parser.add_subparsers(dest="command")

    p_init = subparsers.add_parser("init", help="Write a starter .env template for the Reader SP")
    p_init.add_argument("--env-file", default=".env", help="Target .env path (default: .env)")
    p_init.add_argument("--subscription-id", default="", help="Azure Subscription ID")
    p_init.add_argument("--project-id", default="", help="GCP Project ID (with --platform gcp)")
    p_init.add_argument("--force", action="store_true", help="Overwrite existing .env file")

    p_verify = subparsers.add_parser(
        "verify-identity",
        help="Prove the connector Service Principal holds only the Azure Reader role",
    )
    p_verify.add_argument("--platform", choices=["azure", "gcp"], default=argparse.SUPPRESS)
    p_init.add_argument("--platform", choices=["azure", "gcp"], default=argparse.SUPPRESS)
    p_verify.add_argument("--env-file", default=None, help="Optional .env file path")
    p_verify.add_argument(
        "--demo",
        action="store_true",
        help="Replay real captured Azure telemetry offline at $0.00 cloud cost",
    )
    p_verify.add_argument("--json", action="store_true", help="Print JSON output")
    p_verify.add_argument(
        "--cloud",
        choices=["azure", "gcp", "aws", "all"],
        default="azure",
        help="Cloud identity posture to verify (default: azure)",
    )

    p_scan = subparsers.add_parser(
        "scan",
        help="Run the multi-cloud AI-SPM crawl and MITRE ATLAS / OWASP benchmark",
    )
    p_scan.add_argument("--platform", choices=["azure", "gcp"], default=argparse.SUPPRESS)
    p_scan.add_argument(
        "--cloud",
        choices=["azure", "gcp", "aws", "all"],
        default=None,
        help="Target cloud(s) to scan (default: all if GCP_PROJECT_IDS or AWS_REGIONS/AWS_ROLE_ARN is set, else azure)",
    )
    p_scan.add_argument("--env-file", default=None, help="Optional .env file path")
    p_scan.add_argument(
        "--demo-aws",
        action="store_true",
        help="Include the synthetic AWS discovery replay in demo mode",
    )
    p_scan.add_argument(
        "--demo",
        action="store_true",
        help="Replay real captured Azure telemetry offline at $0.00 cloud cost",
    )
    p_scan.add_argument(
        "--format",
        choices=["table", "json"],
        default="table",
        help="Output format (default: table)",
    )
    p_scan.add_argument("--output", default=None, help="Optional path to save JSON posture report")
    p_scan.add_argument(
        "--fail-on",
        type=str.upper,
        choices=["NONE", "GUARDED", "HIGH", "CRITICAL"],
        default="NONE",
        help="Exit 2 if any workload meets or exceeds risk level (default: NONE)",
    )

    p_serve = subparsers.add_parser(
        "serve",
        help="Start the FastAPI connector & bundled Governance Studio UI",
    )
    p_serve.add_argument("--platform", choices=["azure", "gcp"], default=argparse.SUPPRESS)
    p_serve.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    p_serve.add_argument("--port", type=int, default=8000, help="Bind port (default: 8000)")
    p_serve.add_argument("--env-file", default=None, help="Optional .env file path")
    p_serve.add_argument(
        "--demo-aws",
        action="store_true",
        help="Include the synthetic AWS discovery replay in demo mode",
    )
    p_serve.add_argument(
        "--demo",
        action="store_true",
        help="Replay real captured Azure telemetry offline at $0.00 cloud cost",
    )
    p_serve.add_argument(
        "--open-browser",
        action="store_true",
        help="Open the UI in the default browser after startup",
    )

    p_export = subparsers.add_parser(
        "export",
        help="Export normalized Common Assets, AI Passports, CycloneDX 1.7 AI-BOM, or AI Registry JSON",
    )
    p_export.add_argument("--platform", choices=["azure", "gcp"], default=argparse.SUPPRESS)
    p_export.add_argument(
        "--kind",
        choices=["assets", "passports", "aibom", "registry"],
        required=True,
        help="Normalized artifact kind to export",
    )
    p_export.add_argument(
        "--demo",
        action="store_true",
        help="Replay real captured Azure telemetry offline at $0.00 cloud cost",
    )
    p_export.add_argument("--env-file", default=None, help="Optional .env file path")
    p_export.add_argument(
        "--demo-aws",
        action="store_true",
        help="Include the synthetic AWS discovery replay in demo mode",
    )
    p_export.add_argument("--output", default=None, help="Optional path to save exported JSON")

    p_caps = subparsers.add_parser(
        "capabilities",
        help="Display connector identity posture, supported discovery methods, Azure surfaces, and framework coverage",
    )
    p_caps.add_argument("--platform", choices=["azure", "gcp"], default=argparse.SUPPRESS)
    p_caps.add_argument(
        "--demo",
        action="store_true",
        help="Replay real captured Azure telemetry offline at $0.00 cloud cost",
    )
    p_caps.add_argument("--env-file", default=None, help="Optional .env file path")
    p_caps.add_argument(
        "--demo-aws",
        action="store_true",
        help="Include the synthetic AWS discovery replay in demo mode",
    )
    p_caps.add_argument("--json", action="store_true", help="Print JSON output")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.version:
        print(f"azure-aispm {__version__}")
        return 0

    if args.command == "init":
        return _cmd_init(args)
    if args.command == "verify-identity":
        return _cmd_verify_identity(args)
    if args.command == "scan":
        return _cmd_scan(args)
    if args.command == "serve":
        return _cmd_serve(args)
    if args.command == "export":
        return _cmd_export(args)
    if args.command == "capabilities":
        return _cmd_capabilities(args)

    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
