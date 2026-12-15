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
import main as main_mod  # noqa: E402
from aibom import build_cyclonedx_aibom  # noqa: E402
from normalizer import build_capabilities_report  # noqa: E402
from registry import FAIL_ON_THRESHOLDS  # noqa: E402


def _apply_cli_runtime_flags(args: argparse.Namespace) -> None:
    _apply_env_file(getattr(args, "env_file", None))
    if getattr(args, "demo", False):
        os.environ["AISPM_DEMO_MODE"] = "1"
        demo_replay.set_demo_mode(True)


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


def _format_scan_table(summary) -> str:
    lines = [
        f"Azure AI-SPM Posture Scan — {summary.resource_group} ({summary.location})",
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

    headers = ("Workload", "Risk", "Score", "Kind", "Discovery Sources", "Failing OWASP / MITRE")
    rows = [
        (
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
    env_path = Path(args.env_file)
    if env_path.exists() and not args.force:
        print(
            f"Error: {env_path} already exists. Pass --force to overwrite.",
            file=sys.stderr,
        )
        return 1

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
    if demo_replay.is_demo_mode():
        identity = demo_replay.get_demo_identity()
    else:
        try:
            cfg = config.ConnectorConfig.from_env()
        except KeyError as exc:
            print(
                f"Error: Missing required environment variable {exc}. Run `aispm init` or set CONNECTOR_*.",
                file=sys.stderr,
            )
            return 1

        identity = auth_verifier.verify_reader_only_access(cfg)
    if args.json:
        print(identity.model_dump_json(indent=2))
    else:
        roles = ", ".join(r.get("role_name", "") for r in identity.assigned_roles) or "none"
        print(f"Client ID               : {identity.client_id}")
        print(f"Principal Object ID     : {identity.principal_object_id}")
        print(f"Subscription ID         : {identity.subscription_id}")
        print(f"Assigned Roles          : {roles}")
        print(f"Actions                 : {', '.join(identity.actions) or 'none'}")
        print(f"DataActions             : {', '.join(identity.data_actions) or '[]'}")
        print(f"Least-Privilege Reader  : {identity.is_least_privilege_reader}")
        if identity.control_vs_data_plane_note:
            print(f"Note                    : {identity.control_vs_data_plane_note}")
    return 0 if identity.is_least_privilege_reader else 1


def _cmd_scan(args: argparse.Namespace) -> int:
    _apply_cli_runtime_flags(args)
    try:
        summary = main_mod.execute_live_scan()
    except KeyError as exc:
        print(
            f"Error: Missing required environment variable {exc}. Run `aispm init` or set CONNECTOR_*.",
            file=sys.stderr,
        )
        return 1

    payload_json = summary.model_dump_json(indent=2)
    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(payload_json + "\n", encoding="utf-8")

    if args.format == "json":
        print(payload_json)
    else:
        print(_format_scan_table(summary))

    threshold = FAIL_ON_THRESHOLDS[args.fail_on]
    if threshold is not None and any(w.risk_score >= threshold for w in summary.workloads):
        return 2
    return 0


def _cmd_serve(args: argparse.Namespace) -> int:
    _apply_cli_runtime_flags(args)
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


def _cmd_capabilities(args: argparse.Namespace) -> int:
    _apply_cli_runtime_flags(args)
    try:
        summary = main_mod.load_or_scan()
    except KeyError as exc:
        print(
            f"Error: Missing required environment variable {exc}. Run `aispm init` or set CONNECTOR_*.",
            file=sys.stderr,
        )
        return 1

    arm_data = None if demo_replay.is_demo_mode() else main_mod._last_arm_data
    report = build_capabilities_report(summary, arm_data=arm_data)
    if args.json:
        print(report.model_dump_json(indent=2))
    else:
        print(f"Connector Version       : {report.connector_version}")
        print(f"Platform                : {report.platform}")
        print(
            f"Reader SP Verified      : {report.identity_posture.get('is_least_privilege_reader')}"
        )
        print(
            f"Supported Methods ({len(report.supported_methods)})  : "
            + ", ".join(m["code"] for m in report.supported_methods)
        )
        print("Azure Surfaces Covered  :")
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
        description="Read-Only Azure AI-SPM & Agentic Runtime Governance Connector CLI",
    )
    parser.add_argument(
        "--version",
        "-V",
        action="store_true",
        help="Print package version and exit",
    )

    subparsers = parser.add_subparsers(dest="command")

    p_init = subparsers.add_parser("init", help="Write a starter .env template for the Reader SP")
    p_init.add_argument("--env-file", default=".env", help="Target .env path (default: .env)")
    p_init.add_argument("--subscription-id", default="", help="Azure Subscription ID")
    p_init.add_argument("--force", action="store_true", help="Overwrite existing .env file")

    p_verify = subparsers.add_parser(
        "verify-identity",
        help="Prove the connector Service Principal holds only the Azure Reader role",
    )
    p_verify.add_argument("--env-file", default=None, help="Optional .env file path")
    p_verify.add_argument(
        "--demo",
        action="store_true",
        help="Replay real captured Azure telemetry offline at $0.00 cloud cost",
    )
    p_verify.add_argument("--json", action="store_true", help="Print JSON output")

    p_scan = subparsers.add_parser(
        "scan",
        help="Run the 3-stage Azure AI-SPM crawl and MITRE ATLAS / OWASP benchmark",
    )
    p_scan.add_argument("--env-file", default=None, help="Optional .env file path")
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
    p_serve.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    p_serve.add_argument("--port", type=int, default=8000, help="Bind port (default: 8000)")
    p_serve.add_argument("--env-file", default=None, help="Optional .env file path")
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
    p_export.add_argument("--output", default=None, help="Optional path to save exported JSON")

    p_caps = subparsers.add_parser(
        "capabilities",
        help="Display connector identity posture, supported discovery methods, Azure surfaces, and framework coverage",
    )
    p_caps.add_argument(
        "--demo",
        action="store_true",
        help="Replay real captured Azure telemetry offline at $0.00 cloud cost",
    )
    p_caps.add_argument("--env-file", default=None, help="Optional .env file path")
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
