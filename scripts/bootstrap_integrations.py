"""Interactive CLI bootstrap wizard for TruvanAI integrations (`scripts/bootstrap_integrations.py`).

Automates auto-login/token setup, org/group/workspace discovery, AI alert pull
toggles, Microsoft Sentinel Push Service Principal provisioning (enforcing SP
isolation from `CONNECTOR_CLIENT_ID`), Webhook/Splunk HEC configuration, and
Terraform OPA Gate template generation + missing owner/team tag auditing.

Security invariants:
- Persists credentials atomically with `0600` permissions via `connector/runtime_setup.py`.
- Never prints tokens, client secrets, or HMAC secrets to stdout.
- Validates all outbound URLs via `connector/net_guard.py`.
- Respects `--dry-run` (no disk writes, no `az ad sp create-for-rbac` or role assignments).
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
from typing import Any, Callable, Sequence
from urllib.parse import quote, urlsplit, urlunsplit
import webbrowser

import httpx

ROOT_DIR = Path(__file__).resolve().parent.parent
CONNECTOR_DIR = ROOT_DIR / "connector"
if str(CONNECTOR_DIR) not in sys.path:
    sys.path.insert(0, str(CONNECTOR_DIR))

from collectors import iac_core  # noqa: E402
from collectors.scm.base import SKIP_DIRS, scrub_secrets, validate_org_name  # noqa: E402
from collectors.scm.bitbucket import _bitbucket_headers  # noqa: E402
from collectors.scm.github import GITHUB_API_BASE, _github_headers  # noqa: E402
from collectors.scm.gitlab import _gitlab_headers  # noqa: E402
from config import (  # noqa: E402
    DEFAULT_BITBUCKET_BASE_URL,
    DEFAULT_GITLAB_BASE_URL,
    DEFAULT_SENTINEL_STREAM_NAME,
    DEFAULT_SPLUNK_SOURCE,
    DEFAULT_SPLUNK_SOURCETYPE,
    IntegrationSettingsStore,
    validate_bitbucket_workspace,
)
from integrations.siem_push import (  # noqa: E402
    SENTINEL_DCE_SUFFIXES,
    _normalize_splunk_hec_url,
)
from net_guard import OutboundUrlValidationError, validate_outbound_url  # noqa: E402
from routers.setup_router import (  # noqa: E402
    discover_bitbucket_workspaces,
    discover_github_orgs,
    discover_gitlab_groups,
)
import runtime_setup  # noqa: E402

ALL_STEPS: tuple[str, ...] = (
    "github",
    "gitlab",
    "bitbucket",
    "alerts",
    "sentinel",
    "webhook",
    "splunk",
    "terraform-opa",
)

GITHUB_FINE_GRAINED_PAT_URL = "https://github.com/settings/personal-access-tokens/new"
BITBUCKET_APP_PASSWORD_URL = "https://id.atlassian.com/manage-profile/security/api-tokens"

ALERT_SOURCE_CHOICES: tuple[tuple[str, str, str], ...] = (
    ("1", "defender_alerts_pull_enabled", "Defender AI"),
    ("2", "sentinel_alerts_pull_enabled", "Sentinel Incidents"),
    ("3", "guardduty_alerts_pull_enabled", "AWS GuardDuty AI"),
    ("4", "scc_alerts_pull_enabled", "GCP SCC"),
)

LOOKBACK_CHOICES: dict[str, int] = {
    "1": 24,
    "24h": 24,
    "24": 24,
    "2": 72,
    "72h": 72,
    "72": 72,
    "3": 168,
    "7d": 168,
    "168": 168,
    "4": 720,
    "30d": 720,
    "720": 720,
}

_GITHUB_TERRAFORM_OPA_YAML = """name: TruvanAI Terraform OPA Gate

on:
  pull_request:
    paths:
      - "**.tf"
      - "**.tf.json"
      - "policy/**"
  push:
    branches:
      - main

permissions:
  contents: read

jobs:
  terraform-opa-gate:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@692973e3d937129bcbf40652eb9f2f61becf3332

      - name: Setup Terraform
        uses: hashicorp/setup-terraform@b9cd54a3c349d3f43def1a93b5a25116e8a132be
        with:
          terraform_wrapper: false

      - name: Setup OPA
        uses: open-policy-agent/setup-opa@58038cb5a710557949b76df9b4501715a694127e

      - name: Terraform Plan & Export JSON
        run: |
          terraform init -input=false -backend=false
          terraform plan -out=tfplan.binary
          terraform show -json tfplan.binary > tfplan.json

      - name: Enforce OPA Policy Gate
        run: |
          opa eval --fail-defined --input tfplan.json --data policy/ "data.terraform.deny"
"""

_GITLAB_TERRAFORM_OPA_YAML = """stages:
  - validate

truvanai-terraform-opa-gate:
  stage: validate
  image:
    name: hashicorp/terraform:1.9
    entrypoint: [""]
  script:
    - terraform init -input=false -backend=false
    - terraform plan -out=tfplan.binary
    - terraform show -json tfplan.binary > tfplan.json
    - opa eval --fail-defined --input tfplan.json --data policy/ "data.terraform.deny"
"""


# --------------------------------------------------------------------------- #
# Shared Prompt / Selection / HTTP Helpers
# --------------------------------------------------------------------------- #
def _prompt(message: str, input_fn: Callable[[str], str] | None = None) -> str:
    fn = input_fn if input_fn is not None else input
    return fn(message).strip()


def _prompt_secret(message: str, getpass_fn: Callable[[str], str] | None = None) -> str:
    fn = getpass_fn if getpass_fn is not None else getpass.getpass
    return fn(message).strip()


def _open_browser_or_print(url: str, *, no_browser: bool) -> None:
    print(f"Open URL: {url}")
    if not no_browser:
        try:
            webbrowser.open(url)
        except Exception:  # noqa: BLE001
            pass


def parse_numbered_selection(raw: str, items: Sequence[str]) -> list[str]:
    """Parse `'all'` or 1-based comma/space-separated indices into selected items."""
    text = str(raw or "").strip()
    if not text:
        return []
    if text.lower() in ("all", "a", "*"):
        return list(items)

    tokens = [tok.strip() for tok in text.replace(",", " ").split() if tok.strip()]
    selected: list[str] = []
    seen: set[str] = set()
    for tok in tokens:
        if not tok.isdigit():
            raise ValueError(f"Invalid selection token {tok!r}; enter numbers (e.g. 1,2) or 'all'.")
        idx = int(tok)
        if idx < 1 or idx > len(items):
            raise ValueError(f"Selection {idx} is out of range (1..{len(items)}).")
        val = items[idx - 1]
        if val not in seen:
            seen.add(val)
            selected.append(val)
    return selected


def _normalize_gitlab_base_url(raw: str) -> str:
    """Normalize pasted GitLab web profile/group URLs (e.g. gitlab.com/user) to host root."""
    cleaned = str(raw or "").strip().rstrip("/")
    if not cleaned:
        return DEFAULT_GITLAB_BASE_URL
    parsed = urlsplit(cleaned)
    if parsed.scheme in ("http", "https") and parsed.netloc:
        if (parsed.hostname or "").lower() == "gitlab.com" or parsed.path.strip("/"):
            # Keep scheme://netloc for gitlab.com or self-hosted root URLs.
            return f"{parsed.scheme}://{parsed.netloc}"
    return cleaned


def _normalize_bitbucket_base_url(raw: str) -> str:
    """Normalize pasted Bitbucket web URLs (e.g. bitbucket.org/account/workspaces) to REST API root."""
    cleaned = str(raw or "").strip().rstrip("/")
    if not cleaned:
        return DEFAULT_BITBUCKET_BASE_URL
    parsed = urlsplit(cleaned)
    host = (parsed.hostname or "").lower()
    if host in ("bitbucket.org", "www.bitbucket.org"):
        return DEFAULT_BITBUCKET_BASE_URL
    return cleaned


def _select_from_discovered(
    *,
    label: str,
    discovered: list[str],
    validator: Callable[[str], str | None],
    input_fn: Callable[[str], str] | None = None,
) -> list[str]:
    """Let the user choose from discovered items by number/'all' (default Enter) or 'skip'."""
    if discovered:
        print(f"Discovered {len(discovered)} {label}:")
        for idx, item in enumerate(discovered, start=1):
            print(f"  [{idx}] {item}")
        raw = _prompt(
            f"Select {label} by number (e.g. 1,2), 'all' [Enter = all], or 'skip': ",
            input_fn=input_fn,
        )
        if not raw:
            raw = "all"
        elif raw.strip().lower() in ("skip", "none", "0"):
            return []
        try:
            chosen = parse_numbered_selection(raw, discovered)
        except ValueError:
            chosen = [p.strip().rstrip("/") for p in raw.split(",") if p.strip()]
    else:
        raw = _prompt(
            f"No {label} auto-discovered. Enter comma-separated {label} (or Enter to skip): ",
            input_fn=input_fn,
        )
        if not raw:
            return []
        chosen = [p.strip().rstrip("/") for p in raw.split(",") if p.strip()]

    validated: list[str] = []
    seen: set[str] = set()
    for item in chosen:
        err = validator(item)
        if err is not None:
            print(f"Skipping invalid entry {item!r}: {err}")
            continue
        if item not in seen:
            seen.add(item)
            validated.append(item)
    return validated


def _verify_live_scm_targets(
    *,
    provider: str,
    base_url: str,
    targets: Sequence[str],
    headers: dict[str, str],
    secrets_to_scrub: Sequence[str],
    allow_insecure_local_for_tests: bool = False,
) -> bool:
    """Perform a live read-only probe against selected orgs/groups/workspaces."""
    all_ok = True
    clean_base = base_url.rstrip("/")
    with httpx.Client(timeout=10.0, follow_redirects=False) as client:
        for target in targets:
            if provider == "github":
                url = f"{clean_base}/orgs/{quote(target, safe='')}/repos?type=all&per_page=100"
            elif provider == "gitlab":
                url = (
                    f"{clean_base}/api/v4/groups/{quote(target, safe='')}/projects"
                    "?include_subgroups=true&archived=false&per_page=100"
                )
            else:
                url = f"{clean_base}/repositories/{quote(target, safe='')}?pagelen=50"

            try:
                validate_outbound_url(
                    url,
                    allow_insecure_local_for_tests=allow_insecure_local_for_tests,
                    require_dns_resolution=True,
                )
                resp = client.get(url, headers=headers)
            except (OutboundUrlValidationError, httpx.HTTPError) as exc:
                all_ok = False
                print(f"  [FAIL] {target}: {scrub_secrets(str(exc), secrets_to_scrub)}")
                continue

            if 200 <= resp.status_code < 300:
                print(f"  [OK] {target} (HTTP {resp.status_code})")
            else:
                all_ok = False
                print(f"  [FAIL] {target} (HTTP {resp.status_code})")
    return all_ok


def _build_gitlab_pat_url(base_url: str) -> str:
    parts = urlsplit(base_url.strip() or DEFAULT_GITLAB_BASE_URL)
    scheme = parts.scheme or "https"
    netloc = parts.netloc or "gitlab.com"
    return urlunsplit(
        (
            scheme,
            netloc,
            "/-/user_settings/personal_access_tokens",
            "name=truvanai-readonly&scopes=read_api,read_repository",
            "",
        )
    )


# --------------------------------------------------------------------------- #
# Step 1-3: SCM Providers (GitHub, GitLab, Bitbucket)
# --------------------------------------------------------------------------- #
def bootstrap_github(
    *,
    data_dir: Path,
    no_browser: bool = False,
    dry_run: bool = False,
    base_url: str = GITHUB_API_BASE,
    allow_insecure_local_for_tests: bool = False,
    input_fn: Callable[[str], str] | None = None,
    getpass_fn: Callable[[str], str] | None = None,
) -> dict[str, Any]:
    """Configure GitHub via `gh` CLI or Fine-Grained Read-Only PAT + org discovery."""
    print("\n--- [GitHub] ---")
    token = ""
    gh_bin = shutil.which("gh")
    use_pat = True

    if gh_bin:
        status_proc = subprocess.run(["gh", "auth", "status"], capture_output=True, text=True, check=False)
        if status_proc.returncode != 0:
            ans = _prompt("`gh` CLI is installed but not logged in. Run `gh auth login --web`? [y/N]: ", input_fn=input_fn)
            if ans.lower() in ("y", "yes"):
                subprocess.run(["gh", "auth", "login", "--web"], check=False)

        choice = _prompt(
            "[1] Use gh login token (instant) / [2] Open Fine-Grained Read-Only PAT URL in browser [1]: ",
            input_fn=input_fn,
        ) or "1"
        if choice == "1":
            tok_proc = subprocess.run(["gh", "auth", "token"], capture_output=True, text=True, check=False)
            token = tok_proc.stdout.strip()
            if token:
                use_pat = False
                print("Acquired GitHub token via `gh auth token` (secret not printed).")
            else:
                print("Unable to read token from `gh auth token`; falling back to PAT URL.")

    if use_pat:
        _open_browser_or_print(GITHUB_FINE_GRAINED_PAT_URL, no_browser=no_browser)
        token = _prompt_secret("Paste GitHub Fine-Grained Read-Only PAT (blank to skip): ", getpass_fn=getpass_fn)

    if not token:
        print("Skipped GitHub (no token provided).")
        return {"skipped": True, "provider": "github"}

    disc = discover_github_orgs(
        token=token,
        base_url=base_url,
        allow_insecure_local_for_tests=allow_insecure_local_for_tests,
    )
    if disc.get("message"):
        print(disc["message"])
    selected = _select_from_discovered(
        label="GitHub organizations",
        discovered=list(disc.get("items") or []),
        validator=lambda x: validate_org_name(x, allow_slash=False),
        input_fn=input_fn,
    )
    if not selected:
        print("Skipped GitHub (no organizations selected).")
        return {"skipped": True, "provider": "github"}

    verified = _verify_live_scm_targets(
        provider="github",
        base_url=base_url,
        targets=selected,
        headers=_github_headers(token),
        secrets_to_scrub=(token,),
        allow_insecure_local_for_tests=allow_insecure_local_for_tests,
    )
    if not dry_run:
        runtime_setup.update_scm_setup(
            {"github_orgs": selected, "github_token": token},
            data_dir=data_dir,
        )
        print(f"Saved GitHub configuration ({len(selected)} org(s)) to runtime_setup.json (0600).")
    else:
        print(f"[dry-run] Would save GitHub orgs={selected} (token redacted).")
    return {"skipped": False, "provider": "github", "orgs": selected, "verified": verified}


def bootstrap_gitlab(
    *,
    data_dir: Path,
    no_browser: bool = False,
    dry_run: bool = False,
    default_base_url: str = DEFAULT_GITLAB_BASE_URL,
    allow_insecure_local_for_tests: bool = False,
    input_fn: Callable[[str], str] | None = None,
    getpass_fn: Callable[[str], str] | None = None,
) -> dict[str, Any]:
    """Configure GitLab via `glab` or browser PAT URL + group discovery."""
    print("\n--- [GitLab] ---")
    raw_base = _normalize_gitlab_base_url(
        _prompt(
            f"GitLab Base URL (press Enter for {default_base_url}, only change for self-hosted): ",
            input_fn=input_fn,
        )
        or default_base_url
    )
    try:
        base_url = validate_outbound_url(
            raw_base.rstrip("/"),
            allow_insecure_local_for_tests=allow_insecure_local_for_tests,
            require_dns_resolution=False,
        ).rstrip("/")
    except OutboundUrlValidationError as exc:
        print(f"Invalid GitLab URL: {exc}")
        return {"skipped": True, "provider": "gitlab", "error": str(exc)}

    token = ""
    glab_bin = shutil.which("glab")
    if glab_bin:
        host = urlsplit(base_url).hostname or "gitlab.com"
        status_proc = subprocess.run(
            ["glab", "auth", "status", "--hostname", host],
            capture_output=True,
            text=True,
            check=False,
        )
        if status_proc.returncode == 0:
            choice = _prompt(
                "[1] Use glab config token / [2] Open Read-Only PAT URL in browser [1]: ",
                input_fn=input_fn,
            ) or "1"
            if choice == "1":
                tok_proc = subprocess.run(
                    ["glab", "config", "get", "token", "--host", host],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                token = tok_proc.stdout.strip()

    if not token:
        pat_url = _build_gitlab_pat_url(base_url)
        _open_browser_or_print(pat_url, no_browser=no_browser)
        token = _prompt_secret("Paste GitLab read-only PAT (blank to skip): ", getpass_fn=getpass_fn)

    if not token:
        print("Skipped GitLab (no token provided).")
        return {"skipped": True, "provider": "gitlab"}

    disc = discover_gitlab_groups(
        token=token,
        base_url=base_url,
        allow_insecure_local_for_tests=allow_insecure_local_for_tests,
    )
    if disc.get("message"):
        print(disc["message"])
    selected = _select_from_discovered(
        label="GitLab groups",
        discovered=list(disc.get("items") or []),
        validator=lambda x: validate_org_name(x, allow_slash=True),
        input_fn=input_fn,
    )
    if not selected:
        print("Skipped GitLab (no groups selected).")
        return {"skipped": True, "provider": "gitlab"}

    verified = _verify_live_scm_targets(
        provider="gitlab",
        base_url=base_url,
        targets=selected,
        headers=_gitlab_headers(token),
        secrets_to_scrub=(token,),
        allow_insecure_local_for_tests=allow_insecure_local_for_tests,
    )
    if not dry_run:
        runtime_setup.update_scm_setup(
            {"gitlab_groups": selected, "gitlab_base_url": base_url, "gitlab_token": token},
            data_dir=data_dir,
        )
        print(f"Saved GitLab configuration ({len(selected)} group(s)) to runtime_setup.json (0600).")
    else:
        print(f"[dry-run] Would save GitLab groups={selected} base_url={base_url}.")
    return {"skipped": False, "provider": "gitlab", "groups": selected, "verified": verified}


def bootstrap_bitbucket(
    *,
    data_dir: Path,
    no_browser: bool = False,
    dry_run: bool = False,
    default_base_url: str = DEFAULT_BITBUCKET_BASE_URL,
    allow_insecure_local_for_tests: bool = False,
    input_fn: Callable[[str], str] | None = None,
    getpass_fn: Callable[[str], str] | None = None,
) -> dict[str, Any]:
    """Configure Bitbucket Cloud (Workspace Token or Username+App Password) + workspace discovery."""
    print("\n--- [Bitbucket] ---")
    raw_base = _normalize_bitbucket_base_url(
        _prompt(
            f"Bitbucket API URL (press Enter for {default_base_url}): ",
            input_fn=input_fn,
        )
        or default_base_url
    )
    try:
        base_url = validate_outbound_url(
            raw_base.rstrip("/"),
            allow_insecure_local_for_tests=allow_insecure_local_for_tests,
            require_dns_resolution=False,
        ).rstrip("/")
    except OutboundUrlValidationError as exc:
        print(f"Invalid Bitbucket URL: {exc}")
        return {"skipped": True, "provider": "bitbucket", "error": str(exc)}

    _open_browser_or_print(BITBUCKET_APP_PASSWORD_URL, no_browser=no_browser)
    mode_choice = _prompt(
        "[1] Workspace Access Token / [2] Username + App Password [1]: ",
        input_fn=input_fn,
    ) or "1"

    bb_token = ""
    bb_user = ""
    bb_pw = ""
    auth_mode = "token"
    if mode_choice == "2":
        auth_mode = "app_password"
        bb_user = _prompt("Bitbucket Username (blank to skip): ", input_fn=input_fn)
        if not bb_user:
            print("Skipped Bitbucket (no username provided).")
            return {"skipped": True, "provider": "bitbucket"}
        bb_pw = _prompt_secret("Bitbucket App Password: ", getpass_fn=getpass_fn)
        if not bb_pw:
            print("Skipped Bitbucket (no app password provided).")
            return {"skipped": True, "provider": "bitbucket"}
    else:
        bb_token = _prompt_secret("Bitbucket Workspace Access Token (blank to skip): ", getpass_fn=getpass_fn)
        if not bb_token:
            print("Skipped Bitbucket (no token provided).")
            return {"skipped": True, "provider": "bitbucket"}

    disc = discover_bitbucket_workspaces(
        token=bb_token,
        username=bb_user,
        app_password=bb_pw,
        base_url=base_url,
        allow_insecure_local_for_tests=allow_insecure_local_for_tests,
    )
    if not disc.get("ok"):
        print(
            f"Workspace auto-discovery returned: {disc.get('message', 'unavailable')} "
            "(single-workspace tokens may lack /workspaces scope — falling back to manual slug)."
        )
    elif disc.get("message"):
        print(disc["message"])

    selected = _select_from_discovered(
        label="Bitbucket workspaces",
        discovered=list(disc.get("items") or []),
        validator=validate_bitbucket_workspace,
        input_fn=input_fn,
    )
    if not selected:
        print("Skipped Bitbucket (no workspaces selected).")
        return {"skipped": True, "provider": "bitbucket"}

    secrets_tuple = tuple(s for s in (bb_token, bb_pw, f"{bb_user}:{bb_pw}" if bb_user and bb_pw else "") if s)
    verified = _verify_live_scm_targets(
        provider="bitbucket",
        base_url=base_url,
        targets=selected,
        headers=_bitbucket_headers(token=bb_token, username=bb_user, app_password=bb_pw),
        secrets_to_scrub=secrets_tuple,
        allow_insecure_local_for_tests=allow_insecure_local_for_tests,
    )
    if not dry_run:
        updates: dict[str, Any] = {
            "bitbucket_workspaces": selected,
            "bitbucket_base_url": base_url,
            "bitbucket_auth_mode": auth_mode,
        }
        if auth_mode == "app_password":
            updates["bitbucket_username"] = bb_user
            updates["bitbucket_app_password"] = bb_pw
        else:
            updates["bitbucket_token"] = bb_token
        runtime_setup.update_scm_setup(updates, data_dir=data_dir)
        print(f"Saved Bitbucket configuration ({len(selected)} workspace(s)) to runtime_setup.json (0600).")
    else:
        print(f"[dry-run] Would save Bitbucket workspaces={selected} base_url={base_url}.")
    return {"skipped": False, "provider": "bitbucket", "workspaces": selected, "verified": verified}


# --------------------------------------------------------------------------- #
# Step 4: AI Alert Pull Toggles
# --------------------------------------------------------------------------- #
def bootstrap_alerts(
    *,
    data_dir: Path,
    dry_run: bool = False,
    input_fn: Callable[[str], str] | None = None,
) -> dict[str, Any]:
    """Configure the 4 AI Alert Pull toggles + lookback window."""
    print("\n--- [AI Alert Pull Sources] ---")
    for num, _key, label in ALERT_SOURCE_CHOICES:
        print(f"  [{num}] {label}")
    raw_choices = _prompt(
        "Enable alert sources by number (e.g. 1,2,3,4, 'all', or 'none') [none]: ",
        input_fn=input_fn,
    )

    enabled_keys: set[str] = set()
    if raw_choices and raw_choices.lower() not in ("none", "0"):
        key_list = [k for _n, k, _lbl in ALERT_SOURCE_CHOICES]
        selected_keys = parse_numbered_selection(raw_choices, key_list)
        enabled_keys = set(selected_keys)

    toggle_updates = {key: (key in enabled_keys) for _n, key, _lbl in ALERT_SOURCE_CHOICES}

    raw_lb = _prompt("Alert lookback window [24h / 72h / 7d / 30d] (default 24h): ", input_fn=input_fn) or "24h"
    lb_low = raw_lb.lower()
    if lb_low in LOOKBACK_CHOICES:
        lookback_hours = LOOKBACK_CHOICES[lb_low]
    elif raw_lb.isdigit() and 1 <= int(raw_lb) <= 8760:
        lookback_hours = int(raw_lb)
    else:
        raise ValueError(f"Unsupported lookback value {raw_lb!r}; expected 24h, 72h, 7d, or 30d.")

    alerts_updates: dict[str, Any] = {"alert_lookback_hours": lookback_hours}
    if toggle_updates.get("sentinel_alerts_pull_enabled"):
        ws_raw = _prompt(
            "Optional Sentinel Log Analytics Workspace IDs (comma-separated, or Enter): ",
            input_fn=input_fn,
        )
        if ws_raw:
            alerts_updates["sentinel_workspace_ids"] = [w.strip() for w in ws_raw.split(",") if w.strip()]

    if not dry_run:
        store = IntegrationSettingsStore(db_path=data_dir / "integration_settings.sqlite3")
        store.update_toggles(toggle_updates, updated_by="bootstrap-wizard")
        runtime_setup.update_alerts_setup(alerts_updates, data_dir=data_dir)
        print(f"Saved AI alert pull settings (lookback={lookback_hours}h) to SQLite + runtime_setup.json (0600).")
    else:
        print(f"[dry-run] Would save alert toggles={toggle_updates}, alerts={alerts_updates}.")

    return {"toggles": toggle_updates, "alerts": alerts_updates}


# --------------------------------------------------------------------------- #
# Step 5: Microsoft Sentinel Push (via `az` CLI)
# --------------------------------------------------------------------------- #
def parse_az_dces(raw_json: str) -> list[dict[str, str]]:
    """Parse Azure DCE list JSON (either raw list or ARM `az rest` `{\"value\": [...]}` envelope)."""
    parsed = json.loads(raw_json or "[]")
    data = parsed.get("value") if isinstance(parsed, dict) and isinstance(parsed.get("value"), list) else parsed
    if not isinstance(data, list):
        return []
    out: list[dict[str, str]] = []
    for item in data:
        if not isinstance(item, dict):
            continue
        props = item.get("properties") if isinstance(item.get("properties"), dict) else {}
        logs_ingest = item.get("logsIngestion") or props.get("logsIngestion") or {}
        dce_url = str(logs_ingest.get("endpoint") or "").strip().rstrip("/") if isinstance(logs_ingest, dict) else ""
        if not dce_url:
            continue
        out.append(
            {
                "id": str(item.get("id") or "").strip(),
                "name": str(item.get("name") or "").strip() or dce_url,
                "resourceGroup": str(item.get("resourceGroup") or "").strip(),
                "location": str(item.get("location") or "").strip(),
                "dce_url": dce_url,
            }
        )
    return out


def parse_az_dcrs(raw_json: str) -> list[dict[str, Any]]:
    """Parse Azure DCR list JSON (either raw list or ARM `az rest` `{\"value\": [...]}` envelope)."""
    parsed = json.loads(raw_json or "[]")
    data = parsed.get("value") if isinstance(parsed, dict) and isinstance(parsed.get("value"), list) else parsed
    if not isinstance(data, list):
        return []
    out: list[dict[str, Any]] = []
    for item in data:
        if not isinstance(item, dict):
            continue
        props = item.get("properties") if isinstance(item.get("properties"), dict) else {}
        immutable_id = str(item.get("immutableId") or props.get("immutableId") or "").strip()
        dcr_id = str(item.get("id") or "").strip()
        streams_obj = item.get("streamDeclarations") or props.get("streamDeclarations") or {}
        streams = list(streams_obj.keys()) if isinstance(streams_obj, dict) else []
        if not immutable_id:
            continue
        out.append(
            {
                "id": dcr_id,
                "name": str(item.get("name") or "").strip() or immutable_id,
                "immutableId": immutable_id,
                "streams": streams,
            }
        )
    return out


def parse_az_sp_output(raw_json: str, *, connector_client_id: str = "") -> dict[str, str]:
    """Parse `az ad sp create-for-rbac` JSON and enforce SP isolation from CONNECTOR_CLIENT_ID."""
    data = json.loads(raw_json or "{}")
    if not isinstance(data, dict):
        raise ValueError("Unexpected output from `az ad sp create-for-rbac`.")
    app_id = str(data.get("appId") or "").strip()
    password = str(data.get("password") or "").strip()
    tenant = str(data.get("tenant") or "").strip()
    if not app_id or not password or not tenant:
        raise ValueError("`az ad sp create-for-rbac` output missing appId, password, or tenant.")
    ro_id = str(connector_client_id or "").strip()
    if ro_id and app_id.lower() == ro_id.lower():
        raise ValueError(
            "Refusing Sentinel push SP: created appId matches read-only CONNECTOR_CLIENT_ID; "
            "Sentinel push must use a dedicated, isolated Service Principal."
        )
    return {"appId": app_id, "password": password, "tenant": tenant}


def _run_az_json(cmd: list[str]) -> str:
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"Command {' '.join(cmd[:4])} failed (exit {proc.returncode}).")
    return proc.stdout


def bootstrap_sentinel(
    *,
    data_dir: Path,
    dry_run: bool = False,
    allow_insecure_local_for_tests: bool = False,
    input_fn: Callable[[str], str] | None = None,
) -> dict[str, Any]:
    """Provision an isolated Sentinel Push SP via `az` CLI and persist 6 Sentinel fields."""
    print("\n--- [Microsoft Sentinel Push (DCR Ingestion API)] ---")
    if not shutil.which("az"):
        print("Azure CLI (`az`) not found in PATH; install Azure CLI to auto-provision Sentinel push.")
        return {"skipped": True, "provider": "sentinel"}

    acct_proc = subprocess.run(["az", "account", "show", "--output", "json"], capture_output=True, text=True, check=False)
    if acct_proc.returncode != 0:
        login_ans = _prompt("Not logged into Azure CLI. Run `az login` now? [y/N]: ", input_fn=input_fn)
        if login_ans.lower() not in ("y", "yes"):
            print("Skipped Sentinel Push (Azure CLI login declined).")
            return {"skipped": True, "provider": "sentinel"}
        subprocess.run(["az", "login"], check=False)
        acct_proc = subprocess.run(["az", "account", "show", "--output", "json"], capture_output=True, text=True, check=False)
        if acct_proc.returncode != 0:
            raise RuntimeError("Azure CLI login did not produce an active account.")

    subs_raw = _run_az_json(["az", "account", "list", "--output", "json"])
    subs = [s for s in json.loads(subs_raw or "[]") if isinstance(s, dict) and s.get("id")]
    if not subs:
        raise RuntimeError("No Azure subscriptions returned by `az account list`.")

    print("Azure Subscriptions:")
    for idx, sub in enumerate(subs, start=1):
        marker = " (default)" if sub.get("isDefault") else ""
        print(f"  [{idx}] {sub.get('name', sub['id'])} ({sub['id']}){marker}")
    sub_choice = _prompt("Select subscription [1]: ", input_fn=input_fn) or "1"
    sub_idx = int(sub_choice) - 1
    if sub_idx < 0 or sub_idx >= len(subs):
        raise ValueError("Invalid subscription selection.")
    chosen_sub = subs[sub_idx]
    sub_id = str(chosen_sub["id"]).strip()

    dces = parse_az_dces(
        _run_az_json(
            [
                "az",
                "rest",
                "--method",
                "get",
                "--url",
                f"https://management.azure.com/subscriptions/{sub_id}/providers/Microsoft.Insights/dataCollectionEndpoints?api-version=2022-06-01",
                "--output",
                "json",
            ]
        )
    )
    if not dces:
        raise RuntimeError(f"No Data Collection Endpoints found in subscription {sub_id}.")
    print("Data Collection Endpoints (DCE):")
    for idx, dce in enumerate(dces, start=1):
        print(f"  [{idx}] {dce['name']} -> {dce['dce_url']}")
    dce_choice = _prompt("Select DCE [1]: ", input_fn=input_fn) or "1"
    dce_idx = int(dce_choice) - 1
    if dce_idx < 0 or dce_idx >= len(dces):
        raise ValueError("Invalid DCE selection.")
    chosen_dce = dces[dce_idx]
    dce_url = validate_outbound_url(
        chosen_dce["dce_url"],
        allowed_host_suffixes=SENTINEL_DCE_SUFFIXES,
        allow_insecure_local_for_tests=allow_insecure_local_for_tests,
        require_dns_resolution=False,
    ).rstrip("/")

    dcrs = parse_az_dcrs(
        _run_az_json(
            [
                "az",
                "rest",
                "--method",
                "get",
                "--url",
                f"https://management.azure.com/subscriptions/{sub_id}/providers/Microsoft.Insights/dataCollectionRules?api-version=2022-06-01",
                "--output",
                "json",
            ]
        )
    )
    if not dcrs:
        raise RuntimeError(f"No Data Collection Rules found in subscription {sub_id}.")
    print("Data Collection Rules (DCR):")
    for idx, dcr in enumerate(dcrs, start=1):
        print(f"  [{idx}] {dcr['name']} ({dcr['immutableId']})")
    dcr_choice = _prompt("Select DCR [1]: ", input_fn=input_fn) or "1"
    dcr_idx = int(dcr_choice) - 1
    if dcr_idx < 0 or dcr_idx >= len(dcrs):
        raise ValueError("Invalid DCR selection.")
    chosen_dcr = dcrs[dcr_idx]

    default_stream = (
        chosen_dcr["streams"][0] if chosen_dcr.get("streams") else DEFAULT_SENTINEL_STREAM_NAME
    )
    stream_name = _prompt(f"Sentinel stream name [{default_stream}]: ", input_fn=input_fn) or default_stream

    if dry_run:
        print(
            "[dry-run] Would prompt confirmation, create SP 'sp-truvanai-sentinel-push', "
            f"assign 'Monitoring Metrics Publisher' on DCR {chosen_dcr['id']}, "
            "and save 6 Sentinel fields to runtime_setup.json."
        )
        return {
            "skipped": False,
            "dry_run": True,
            "provider": "sentinel",
            "dce_url": dce_url,
            "dcr_immutable_id": chosen_dcr["immutableId"],
            "stream_name": stream_name,
        }

    confirm = _prompt(
        "Create dedicated SP `sp-truvanai-sentinel-push` and assign `Monitoring Metrics Publisher` "
        f"on DCR `{chosen_dcr['name']}`? [y/N]: ",
        input_fn=input_fn,
    )
    if confirm.lower() not in ("y", "yes"):
        print("Aborted Sentinel SP creation (confirmation declined).")
        return {"skipped": True, "provider": "sentinel"}

    sp_raw = _run_az_json(
        ["az", "ad", "sp", "create-for-rbac", "--name", "sp-truvanai-sentinel-push", "--skip-assignment", "--output", "json"]
    )
    sp = parse_az_sp_output(
        sp_raw,
        connector_client_id=os.getenv("CONNECTOR_CLIENT_ID", "").strip(),
    )

    _run_az_json(
        [
            "az",
            "role",
            "assignment",
            "create",
            "--assignee",
            sp["appId"],
            "--role",
            "Monitoring Metrics Publisher",
            "--scope",
            chosen_dcr["id"],
            "--output",
            "json",
        ]
    )

    runtime_setup.update_siem_setup(
        {
            "sentinel_dce_url": dce_url,
            "sentinel_dcr_immutable_id": chosen_dcr["immutableId"],
            "sentinel_stream_name": stream_name,
            "sentinel_push_tenant_id": sp["tenant"],
            "sentinel_push_client_id": sp["appId"],
            "sentinel_push_client_secret": sp["password"],
        },
        data_dir=data_dir,
    )
    print(
        f"Saved Sentinel Push configuration (appId={sp['appId']}, stream={stream_name}; secret stored 0600, not printed)."
    )
    return {
        "skipped": False,
        "provider": "sentinel",
        "dce_url": dce_url,
        "dcr_immutable_id": chosen_dcr["immutableId"],
        "stream_name": stream_name,
        "client_id": sp["appId"],
        "tenant_id": sp["tenant"],
    }


# --------------------------------------------------------------------------- #
# Step 6-7: Signed Webhook & Splunk HEC
# --------------------------------------------------------------------------- #
def bootstrap_webhook(
    *,
    data_dir: Path,
    dry_run: bool = False,
    allow_insecure_local_for_tests: bool = False,
    input_fn: Callable[[str], str] | None = None,
    getpass_fn: Callable[[str], str] | None = None,
) -> dict[str, Any]:
    """Configure HTTPS Signed Webhook SIEM sink (auto-generating 64-hex HMAC secret if blank)."""
    print("\n--- [Signed Webhook SIEM Push] ---")
    raw_url = _prompt("Webhook HTTPS URL (blank to skip): ", input_fn=input_fn)
    if not raw_url:
        print("Skipped Webhook.")
        return {"skipped": True, "provider": "webhook"}

    validated_url = validate_outbound_url(
        raw_url,
        allow_insecure_local_for_tests=allow_insecure_local_for_tests,
        require_dns_resolution=False,
    ).rstrip("/")

    secret = _prompt_secret("Webhook HMAC secret (Enter to auto-generate 64-hex secret): ", getpass_fn=getpass_fn)
    auto_generated = False
    if not secret:
        secret = secrets.token_hex(32)
        auto_generated = True

    if not dry_run:
        runtime_setup.update_siem_setup(
            {"webhook_url": validated_url, "webhook_secret": secret},
            data_dir=data_dir,
        )
        gen_note = " (auto-generated 64-hex HMAC secret)" if auto_generated else ""
        print(f"Saved Webhook configuration{gen_note} to runtime_setup.json (0600).")
    else:
        print(f"[dry-run] Would save webhook_url={validated_url} (secret redacted).")
    return {"skipped": False, "provider": "webhook", "url": validated_url, "auto_generated": auto_generated}


def bootstrap_splunk(
    *,
    data_dir: Path,
    dry_run: bool = False,
    allow_insecure_local_for_tests: bool = False,
    input_fn: Callable[[str], str] | None = None,
    getpass_fn: Callable[[str], str] | None = None,
) -> dict[str, Any]:
    """Configure HTTPS Splunk HEC SIEM push sink."""
    print("\n--- [Splunk HEC SIEM Push] ---")
    raw_url = _prompt("Splunk HEC HTTPS URL (blank to skip): ", input_fn=input_fn)
    if not raw_url:
        print("Skipped Splunk HEC.")
        return {"skipped": True, "provider": "splunk"}

    normalized_url = _normalize_splunk_hec_url(raw_url)
    validate_outbound_url(
        normalized_url,
        allow_insecure_local_for_tests=allow_insecure_local_for_tests,
        require_dns_resolution=False,
    )
    clean_url = runtime_setup.sanitize_setup_url(raw_url).rstrip("/")

    token = _prompt_secret("Splunk HEC Token (blank to skip): ", getpass_fn=getpass_fn)
    if not token:
        print("Skipped Splunk HEC (no token provided).")
        return {"skipped": True, "provider": "splunk"}

    index = _prompt("Splunk index (optional): ", input_fn=input_fn)
    source = _prompt(f"Splunk source [{DEFAULT_SPLUNK_SOURCE}]: ", input_fn=input_fn) or DEFAULT_SPLUNK_SOURCE
    sourcetype = (
        _prompt(f"Splunk sourcetype [{DEFAULT_SPLUNK_SOURCETYPE}]: ", input_fn=input_fn)
        or DEFAULT_SPLUNK_SOURCETYPE
    )

    if not dry_run:
        runtime_setup.update_siem_setup(
            {
                "splunk_hec_url": clean_url,
                "splunk_hec_token": token,
                "splunk_hec_index": index,
                "splunk_hec_source": source,
                "splunk_hec_sourcetype": sourcetype,
            },
            data_dir=data_dir,
        )
        print("Saved Splunk HEC configuration to runtime_setup.json (0600).")
    else:
        print(f"[dry-run] Would save splunk_hec_url={clean_url} (token redacted).")
    return {"skipped": False, "provider": "splunk", "url": clean_url}


# --------------------------------------------------------------------------- #
# Step 8: Terraform OPA Gate Templates & Owner/Team Tag Audit
# --------------------------------------------------------------------------- #
def generate_terraform_opa_templates(
    output_dir: Path | str,
    *,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Generate enforcing GitHub Actions and GitLab CI Terraform OPA gate templates."""
    root = Path(output_dir)
    templates = {
        ".github/workflows/truvanai-terraform-opa-gate.yml": _GITHUB_TERRAFORM_OPA_YAML,
        ".gitlab-ci-terraform-opa.yml": _GITLAB_TERRAFORM_OPA_YAML,
    }
    written: list[str] = []
    if not dry_run:
        for rel_path, content in templates.items():
            dest = root / rel_path
            dest.parent.mkdir(parents=True, exist_ok=True)
            if dest.is_symlink() or dest.parent.is_symlink():
                raise ValueError(f"Refusing to write template through symlink: {dest}")
            dest.write_text(content, encoding="utf-8")
            written.append(str(dest))
    return {"files": templates, "written": written, "dry_run": dry_run}


def audit_terraform_owner_tags(target_dir: Path | str) -> dict[str, Any]:
    """Audit local Terraform files via `iac_core.parse_iac_files` for missing `owner`/`team` tags."""
    root = Path(target_dir)
    tf_files: list[dict[str, str]] = []
    if root.is_dir():
        for path in sorted(root.rglob("*")):
            if not path.is_file():
                continue
            low = path.name.lower()
            if not (low.endswith(".tf") or low.endswith(".tf.json")):
                continue
            rel = path.relative_to(root).as_posix()
            parts = rel.split("/")[:-1]
            if any(seg.lower() in SKIP_DIRS for seg in parts):
                continue
            try:
                text = path.read_text(encoding="utf-8")
            except OSError:
                continue
            tf_files.append({"path": rel, "text": text})

    declarations = iac_core.parse_iac_files(tf_files, iac_kinds=("terraform",))
    missing_tags: list[dict[str, Any]] = []
    for decl in declarations:
        tags = decl.get("tags") if isinstance(decl.get("tags"), dict) else {}
        owner = str(decl.get("owner_hint") or tags.get("owner") or "").strip()
        team = str(decl.get("team_hint") or tags.get("team") or "").strip()
        missing: list[str] = []
        if not owner:
            missing.append("owner")
        if not team:
            missing.append("team")
        if missing:
            missing_tags.append(
                {
                    "address": str(decl.get("address") or ""),
                    "canonical_resource_type": str(decl.get("canonical_resource_type") or ""),
                    "file_path": str(decl.get("file_path") or ""),
                    "line": decl.get("line"),
                    "missing": missing,
                }
            )

    return {
        "ok": len(missing_tags) == 0,
        "target_dir": str(root),
        "scanned_files": len(tf_files),
        "total_resources": len(declarations),
        "compliant_count": len(declarations) - len(missing_tags),
        "missing_tags": missing_tags,
    }


def bootstrap_terraform_opa(
    *,
    dry_run: bool = False,
    input_fn: Callable[[str], str] | None = None,
) -> dict[str, Any]:
    """Generate Terraform OPA gate CI templates and audit local Terraform AI resources."""
    print("\n--- [Terraform OPA Gate & Owner/Team Tag Audit] ---")
    repo_dir_raw = _prompt("Repository directory for CI templates [.]: ", input_fn=input_fn) or "."
    gen = generate_terraform_opa_templates(Path(repo_dir_raw).expanduser(), dry_run=dry_run)
    if dry_run:
        print(f"[dry-run] Would write {list(gen['files'].keys())} under {repo_dir_raw}.")
    else:
        print(f"Generated Terraform OPA gate templates: {', '.join(gen['written'])}")

    tf_dir_raw = _prompt("Terraform directory to audit for owner/team tags [.]: ", input_fn=input_fn) or "."
    audit = audit_terraform_owner_tags(Path(tf_dir_raw).expanduser())
    print(
        f"Terraform audit: {audit['total_resources']} AI resource(s) across {audit['scanned_files']} file(s); "
        f"{len(audit['missing_tags'])} missing owner/team tags."
    )
    for item in audit["missing_tags"]:
        print(
            f"  [MISSING {','.join(item['missing'])}] {item['address']} "
            f"({item['file_path']}:{item['line']})"
        )
    return {"templates": gen, "audit": audit}


# --------------------------------------------------------------------------- #
# CLI Entry Point
# --------------------------------------------------------------------------- #
def parse_only_steps(raw_only: str | None) -> list[str]:
    """Parse `--only` CSV into validated ordered step names."""
    if not raw_only or not raw_only.strip():
        return list(ALL_STEPS)
    steps: list[str] = []
    seen: set[str] = set()
    for part in raw_only.split(","):
        step = part.strip().lower()
        if not step:
            continue
        if step not in ALL_STEPS:
            raise ValueError(f"Unknown --only step {step!r}. Allowed: {', '.join(ALL_STEPS)}")
        if step not in seen:
            seen.add(step)
            steps.append(step)
    if not steps:
        raise ValueError("No valid steps provided to --only.")
    return steps


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="TruvanAI interactive integration bootstrap wizard (SCM, Alerts, SIEM, Terraform OPA).",
    )
    parser.add_argument(
        "--only",
        default="",
        help=f"Comma-separated steps to run ({','.join(ALL_STEPS)}).",
    )
    parser.add_argument(
        "--no-browser",
        action="store_true",
        help="Print auth/PAT URLs instead of opening a browser.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview actions without modifying files or provisioning Azure Service Principals.",
    )
    parser.add_argument(
        "--data-dir",
        default="",
        help="Override persistent data directory for runtime_setup.json and integration_settings.sqlite3.",
    )
    return parser


def main(
    argv: Sequence[str] | None = None,
    *,
    input_fn: Callable[[str], str] | None = None,
    getpass_fn: Callable[[str], str] | None = None,
    allow_insecure_local_for_tests: bool = False,
    github_base_url: str = GITHUB_API_BASE,
) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    try:
        steps = parse_only_steps(args.only)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    data_dir = (
        Path(args.data_dir).expanduser()
        if args.data_dir.strip()
        else runtime_setup.resolve_runtime_data_dir()
    )

    try:
        for step in steps:
            if step == "github":
                bootstrap_github(
                    data_dir=data_dir,
                    no_browser=args.no_browser,
                    dry_run=args.dry_run,
                    base_url=github_base_url,
                    allow_insecure_local_for_tests=allow_insecure_local_for_tests,
                    input_fn=input_fn,
                    getpass_fn=getpass_fn,
                )
            elif step == "gitlab":
                bootstrap_gitlab(
                    data_dir=data_dir,
                    no_browser=args.no_browser,
                    dry_run=args.dry_run,
                    allow_insecure_local_for_tests=allow_insecure_local_for_tests,
                    input_fn=input_fn,
                    getpass_fn=getpass_fn,
                )
            elif step == "bitbucket":
                bootstrap_bitbucket(
                    data_dir=data_dir,
                    no_browser=args.no_browser,
                    dry_run=args.dry_run,
                    allow_insecure_local_for_tests=allow_insecure_local_for_tests,
                    input_fn=input_fn,
                    getpass_fn=getpass_fn,
                )
            elif step == "alerts":
                bootstrap_alerts(
                    data_dir=data_dir,
                    dry_run=args.dry_run,
                    input_fn=input_fn,
                )
            elif step == "sentinel":
                bootstrap_sentinel(
                    data_dir=data_dir,
                    dry_run=args.dry_run,
                    allow_insecure_local_for_tests=allow_insecure_local_for_tests,
                    input_fn=input_fn,
                )
            elif step == "webhook":
                bootstrap_webhook(
                    data_dir=data_dir,
                    dry_run=args.dry_run,
                    allow_insecure_local_for_tests=allow_insecure_local_for_tests,
                    input_fn=input_fn,
                    getpass_fn=getpass_fn,
                )
            elif step == "splunk":
                bootstrap_splunk(
                    data_dir=data_dir,
                    dry_run=args.dry_run,
                    allow_insecure_local_for_tests=allow_insecure_local_for_tests,
                    input_fn=input_fn,
                    getpass_fn=getpass_fn,
                )
            elif step == "terraform-opa":
                bootstrap_terraform_opa(
                    dry_run=args.dry_run,
                    input_fn=input_fn,
                )
    except Exception as exc:  # noqa: BLE001
        print(f"Bootstrap error: {exc}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
