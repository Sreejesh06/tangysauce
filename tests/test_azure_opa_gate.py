"""Azure OPA CI gate tests: Rego v1 policy/test structure, workflow wiring, Bicep exemptions, and local Bicep compilation."""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import cast

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
OPA_DIR = ROOT / "infra/opa"
WORKFLOW_PATH = ROOT / ".github/workflows/opa-gate.yml"

EXEMPT_RE = re.compile(r"^//[ \t]*aispm-opa:[ \t]*exempt[ \t]+\S")

AZURE_REGO_FILES: dict[str, str] = {
    "azure_ai_guardrails.rego": "aispm.azure",
    "azure_ai_guardrails_test.rego": "aispm.azure_test",
    "azure_arm_guardrails.rego": "aispm.azure_arm",
    "azure_arm_guardrails_test.rego": "aispm.azure_arm_test",
}


def _as_dict(value: object) -> dict[object, object]:
    assert isinstance(value, dict)
    return cast(dict[object, object], value)


def _as_str_dict(value: object) -> dict[str, object]:
    raw = _as_dict(value)
    return {str(k): v for k, v in raw.items()}


def _maybe_str_dict(value: object) -> dict[str, object] | None:
    if not isinstance(value, dict):
        return None
    raw = cast(dict[object, object], value)
    return {str(k): v for k, v in raw.items()}


def _as_list(value: object) -> list[object]:
    assert isinstance(value, list)
    return cast(list[object], value)


def _load_json_dict(text: str) -> dict[str, object]:
    parsed: object = cast(object, json.loads(text))
    return _as_str_dict(parsed)


def _load_workflow() -> dict[object, object]:
    raw: object = cast(object, yaml.safe_load(WORKFLOW_PATH.read_text(encoding="utf-8")))
    return _as_dict(raw)


def _workflow_trigger(wf: dict[object, object]) -> dict[str, object]:
    # PyYAML 1.1 parses unquoted `on:` as boolean True.
    trig_obj = wf["on"] if "on" in wf else wf[True]
    return _as_str_dict(trig_obj)


def _is_bicep_exempt_comment(path: Path) -> bool:
    lines = path.read_text(encoding="utf-8").splitlines()
    if not lines:
        return False
    return EXEMPT_RE.match(lines[0].rstrip("\r")) is not None


def _is_bicep_exempt(path: Path, cfg: dict[str, object]) -> bool:
    if _is_bicep_exempt_comment(path):
        return True
    exemptions = _maybe_str_dict(cfg.get("bicep_exemptions")) or {}
    try:
        rel = path.resolve().relative_to(ROOT.resolve()).as_posix()
    except ValueError:
        rel = path.name
    reason = exemptions.get(rel)
    return isinstance(reason, str) and bool(reason.strip())


def _strip_rego_comments_and_strings(src: str) -> str:
    """Strip Rego double-quoted strings and `#` line comments for bracket-balance checks."""
    out: list[str] = []
    i = 0
    n = len(src)
    while i < n:
        ch = src[i]
        if ch == '"':
            i += 1
            while i < n:
                if src[i] == "\\":
                    i += 2
                    continue
                if src[i] == '"':
                    i += 1
                    break
                i += 1
        elif ch == "#":
            while i < n and src[i] != "\n":
                i += 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _iter_arm_resources(doc: dict[str, object]) -> list[tuple[str, dict[str, object]]]:
    """Mirror of aispm.azure_arm resource extraction (array, symbolic object, nested child, nested deployment)."""
    found: list[tuple[str, dict[str, object]]] = []

    def _collect(container: object, parent_type: str | None = None) -> None:
        if isinstance(container, list):
            items: list[object] = cast(list[object], container)
        elif isinstance(container, dict):
            items = list(cast(dict[object, object], container).values())
        else:
            return
        for raw_res in items:
            res = _maybe_str_dict(raw_res)
            if res is None:
                continue
            rtype = res.get("type")
            name = res.get("name")
            if not isinstance(rtype, str) or not isinstance(name, str) or res.get("existing") is True:
                continue
            full_type = rtype.lower() if "/" in rtype or not parent_type else f"{parent_type}/{rtype}".lower()
            found.append((full_type, res))
            if "resources" in res:
                _collect(res["resources"], parent_type=full_type)
            props = _maybe_str_dict(res.get("properties"))
            if full_type == "microsoft.resources/deployments" and props is not None:
                tpl = _maybe_str_dict(props.get("template"))
                if tpl is not None and "resources" in tpl:
                    _collect(tpl["resources"], parent_type=None)

    _collect(doc.get("resources"))
    return found


def _is_arm_expr(val: object) -> bool:
    return isinstance(val, str) and val.startswith("[") and not val.startswith("[[")


def _static_arm_denies(doc: dict[str, object], cfg: dict[str, object]) -> list[str]:
    """Lightweight Python mirror of aispm.azure_arm static deny checks for verifying compiled Bicep templates."""
    approved = {str(loc).strip().lower().replace(" ", "") for loc in _as_list(cfg["azure_approved_locations"])}
    req_tags = [str(t) for t in _as_list(cfg["required_tags"])]
    pub_types = {
        "microsoft.cognitiveservices/accounts",
        "microsoft.machinelearningservices/workspaces",
        "microsoft.machinelearningservices/registries",
        "microsoft.search/searchservices",
        "microsoft.keyvault/vaults",
    }
    ai_types = {
        "microsoft.cognitiveservices/accounts",
        "microsoft.machinelearningservices/workspaces",
        "microsoft.machinelearningservices/registries",
        "microsoft.search/searchservices",
    }
    denies: list[str] = []
    for rtype, res in _iter_arm_resources(doc):
        name = str(res.get("name", ""))
        raw_props = res.get("properties", {})
        parsed_props = _maybe_str_dict(raw_props)
        if parsed_props is not None:
            props: dict[str, object] | None = parsed_props
        elif _is_arm_expr(raw_props):
            props = None
        else:
            props = {}
        if rtype == "microsoft.cognitiveservices/accounts" and props is not None:
            dla = props.get("disableLocalAuth", False)
            if not _is_arm_expr(dla) and dla is not True:
                denies.append(f"disableLocalAuth:{rtype}:{name}")
        if rtype in pub_types and props is not None:
            pna = props.get("publicNetworkAccess", "Enabled")
            if not _is_arm_expr(pna) and not (isinstance(pna, str) and pna.lower() == "disabled"):
                denies.append(f"publicNetworkAccess:{rtype}:{name}")
        if rtype in ai_types:
            raw_tags = res.get("tags", {})
            if not _is_arm_expr(raw_tags):
                tags = _maybe_str_dict(raw_tags) or {}
                for tag_key in req_tags:
                    tag_val = tags.get(tag_key)
                    if not (isinstance(tag_val, str) and tag_val.strip()):
                        denies.append(f"tag:{tag_key}:{rtype}:{name}")
            loc = res.get("location", "")
            if isinstance(loc, str) and not _is_arm_expr(loc):
                norm = loc.strip().lower().replace(" ", "")
                if norm and norm not in approved:
                    denies.append(f"location:{loc}:{rtype}:{name}")
    return denies


def test_workflow_triggers_on_bicep_and_evaluates_azure_packages() -> None:
    wf = _load_workflow()
    wf_text = WORKFLOW_PATH.read_text(encoding="utf-8")
    pr_cfg = _as_str_dict(_workflow_trigger(wf)["pull_request"])
    pr_paths = [str(p) for p in _as_list(pr_cfg["paths"])]
    assert "**/*.bicep" in pr_paths
    assert "*.bicep" in pr_paths
    assert "**/*.tf" in pr_paths
    assert "infra/opa/**" in pr_paths

    jobs = _as_str_dict(wf["jobs"])
    opa_job = _as_str_dict(jobs["opa"])
    steps = [_as_str_dict(s) for s in _as_list(opa_job["steps"])]
    step_runs = [str(s.get("run", "")) for s in steps]
    tf_step = next((r for r in step_runs if "terraform plan" in r), "")
    bicep_step = next((r for r in step_runs if "az bicep build" in r), "")

    assert "data.aispm.terraform.deny" in tf_step
    assert "data.aispm.gcp.deny" in tf_step
    assert "data.aispm.azure.deny" in tf_step

    assert "az bicep install" in bicep_step
    assert "data.aispm.azure_arm.deny" in bicep_step
    assert "data.aispm.azure_arm.warn" in bicep_step
    assert "bicep_exemptions" in bicep_step
    assert "aispm-opa:" in bicep_step and "exempt" in bicep_step
    assert "azure.ai.guardrails" not in wf_text


def test_azure_rego_files_exist_declare_rego_v1_and_expected_packages() -> None:
    for filename, expected_pkg in AZURE_REGO_FILES.items():
        path = OPA_DIR / filename
        assert path.is_file(), f"Missing Rego file: {path}"
        content = path.read_text(encoding="utf-8")
        assert re.search(rf"^package {re.escape(expected_pkg)}$", content, re.M), (
            f"{filename} must declare `package {expected_pkg}`"
        )
        assert re.search(r"^import rego\.v1$", content, re.M), f"{filename} must declare `import rego.v1`"
        assert not re.search(r"^(deny|warn)\[", content, re.M), f"{filename} uses legacy Rego v0 partial-set syntax"

        stripped = _strip_rego_comments_and_strings(content)
        assert stripped.count("{") == stripped.count("}"), f"Unbalanced braces in {filename}"
        assert stripped.count("[") == stripped.count("]"), f"Unbalanced brackets in {filename}"
        assert stripped.count("(") == stripped.count(")"), f"Unbalanced parens in {filename}"


def test_azure_rego_rule_and_test_coverage() -> None:
    tf_rego = (OPA_DIR / "azure_ai_guardrails.rego").read_text(encoding="utf-8")
    tf_tests = (OPA_DIR / "azure_ai_guardrails_test.rego").read_text(encoding="utf-8")
    arm_rego = (OPA_DIR / "azure_arm_guardrails.rego").read_text(encoding="utf-8")
    arm_tests = (OPA_DIR / "azure_arm_guardrails_test.rego").read_text(encoding="utf-8")

    assert len(re.findall(r"^deny contains msg if", tf_rego, re.M)) >= 6
    assert len(re.findall(r"^test_[a-z0-9_]+ if", tf_tests, re.M)) >= 14
    assert "import data.aispm.azure" in tf_tests

    assert len(re.findall(r"^deny contains msg if", arm_rego, re.M)) >= 6
    assert len(re.findall(r"^warn contains msg if", arm_rego, re.M)) >= 8
    for needle in (
        "disableLocalAuth",
        "publicNetworkAccess",
        "approved_locations",
        "required_tags",
        "is_arm_expr",
        "walk(input",
        "microsoft.cognitiveservices/accounts",
        "microsoft.machinelearningservices/workspaces",
        "microsoft.search/searchservices",
        "microsoft.network/networksecuritygroups",
    ):
        assert needle in arm_rego, f"Expected `{needle}` in azure_arm_guardrails.rego"

    assert len(re.findall(r"^test_[a-z0-9_]+ if", arm_tests, re.M)) >= 14
    assert "import data.aispm.azure_arm" in arm_tests
    assert '"languageVersion": "2.0"' in arm_tests
    assert "azure_arm.warn" in arm_tests
    assert "Microsoft.Resources/deployments" in arm_tests


def test_no_stale_azure_ai_guardrails_package_references() -> None:
    ignored_dirs = {".git", ".venv", "node_modules", "__pycache__", ".pytest_cache"}
    stale_hits: list[str] = []
    for path in ROOT.rglob("*"):
        if any(part in ignored_dirs for part in path.parts) or not path.is_file():
            continue
        if path == Path(__file__).resolve():
            continue
        if path.suffix not in {".rego", ".yml", ".yaml", ".py", ".md", ".json", ".bicep", ".sh"}:
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        if "azure.ai.guardrails" in text:
            stale_hits.append(str(path.relative_to(ROOT)))
    assert stale_hits == [], f"Stale `azure.ai.guardrails` references found in: {stale_hits}"


def test_config_json_preserves_existing_keys_and_adds_azure_lists() -> None:
    cfg_root = _load_json_dict((OPA_DIR / "config.json").read_text(encoding="utf-8"))
    aispm = _as_str_dict(cfg_root["aispm"])
    cfg = _as_str_dict(aispm["config"])
    assert _as_list(cfg["approved_regions"]) == ["us-east-1"]
    assert isinstance(cfg["approved_models"], list)
    assert "ml.m5.large" in _as_list(cfg["approved_instances"])
    assert "swedencentral" in _as_list(cfg["azure_approved_locations"])
    assert {str(t) for t in _as_list(cfg["required_tags"])} == {"owner", "agent", "repo"}
    exemptions = _as_str_dict(cfg["bicep_exemptions"])
    assert set(exemptions) == {"infra/main.bicep", "infra/coverage.bicep"}
    assert all(isinstance(v, str) and v.strip() for v in exemptions.values())


def test_bicep_exemption_mechanism_exempts_only_lab_templates(tmp_path: Path) -> None:
    wf_text = WORKFLOW_PATH.read_text(encoding="utf-8")
    cfg_path = OPA_DIR / "config.json"
    cfg_root = _load_json_dict(cfg_path.read_text(encoding="utf-8"))
    cfg = _as_str_dict(_as_str_dict(cfg_root["aispm"])["config"])

    m_grep = re.search(r"grep -Eq '([^']+)'", wf_text)
    assert m_grep is not None, "Workflow must define a POSIX `grep -Eq` exemption matcher"
    grep_pattern = m_grep.group(1)

    m_py = re.search(r"python3 -c '([^']+)'", wf_text)
    assert m_py is not None, "Workflow must look up `bicep_exemptions` in config.json"
    py_snippet = m_py.group(1)

    def _workflow_config_exempt(config_file: Path, rel_path: str) -> bool:
        res = subprocess.run(
            ["python3", "-c", py_snippet, str(config_file), rel_path],
            capture_output=True,
            text=True,
            check=True,
        )
        return bool(res.stdout.strip())

    def _grep_matches_first_line(path: Path) -> bool:
        first_line = path.read_text(encoding="utf-8").splitlines()[0].rstrip("\r")
        res = subprocess.run(
            ["grep", "-Eq", grep_pattern],
            input=first_line + "\n",
            capture_output=True,
            text=True,
            check=False,
        )
        return res.returncode == 0

    exempt_templates = [ROOT / "infra/main.bicep", ROOT / "infra/coverage.bicep"]
    non_exempt_templates = [
        ROOT / "infra/budget.bicep",
        ROOT / "infra/budget_rg.bicep",
        ROOT / "infra/control/azure_ai_policies.bicep",
    ]
    for path in exempt_templates:
        rel = path.relative_to(ROOT).as_posix()
        assert _is_bicep_exempt(path, cfg) and _workflow_config_exempt(cfg_path, rel), f"Expected exempt: {rel}"
    for path in non_exempt_templates:
        rel = path.relative_to(ROOT).as_posix()
        assert not _is_bicep_exempt(path, cfg), f"Must NOT be exempt: {rel}"
        assert not _workflow_config_exempt(cfg_path, rel) and not _grep_matches_first_line(path)

    # Blank reason in config.json must NOT exempt.
    blank_cfg = tmp_path / "config.json"
    _ = blank_cfg.write_text(
        json.dumps({"aispm": {"config": {"bicep_exemptions": {"infra/blank.bicep": "   "}}}}),
        encoding="utf-8",
    )
    assert not _workflow_config_exempt(blank_cfg, "infra/blank.bicep")

    # Inline comment edge cases: reason is mandatory and comment must be on line 1.
    no_reason = tmp_path / "no_reason.bicep"
    _ = no_reason.write_text("// aispm-opa: exempt   \ntargetScope = 'resourceGroup'\n", encoding="utf-8")
    assert not _is_bicep_exempt(no_reason, cfg) and not _grep_matches_first_line(no_reason)

    second_line = tmp_path / "second_line.bicep"
    _ = second_line.write_text("targetScope = 'resourceGroup'\n// aispm-opa: exempt lab\n", encoding="utf-8")
    assert not _is_bicep_exempt(second_line, cfg) and not _grep_matches_first_line(second_line)

    valid_exempt = tmp_path / "valid_exempt.bicep"
    _ = valid_exempt.write_text(
        "// aispm-opa: exempt intentional security lab\ntargetScope = 'resourceGroup'\n",
        encoding="utf-8",
    )
    assert _is_bicep_exempt(valid_exempt, cfg) and _grep_matches_first_line(valid_exempt)


@pytest.mark.skipif(shutil.which("az") is None, reason="az CLI not on PATH")
def test_all_repo_bicep_templates_compile_and_match_exemption_status() -> None:
    cfg_root = _load_json_dict((OPA_DIR / "config.json").read_text(encoding="utf-8"))
    cfg = _as_str_dict(_as_str_dict(cfg_root["aispm"])["config"])
    bicep_files = sorted((ROOT / "infra").rglob("*.bicep"))
    assert len(bicep_files) >= 5

    for path in bicep_files:
        proc = subprocess.run(
            ["az", "bicep", "build", "--file", str(path), "--stdout"],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        assert proc.returncode == 0, f"az bicep build failed for {path}: {proc.stderr}"
        arm_doc = _load_json_dict(proc.stdout)
        assert "resources" in arm_doc

        denies = _static_arm_denies(arm_doc, cfg)
        if _is_bicep_exempt(path, cfg):
            assert len(denies) > 0, f"Exempt template {path} has no violations; remove stale exemption"
        else:
            assert denies == [], f"Non-exempt template {path} has policy violations: {denies}"


@pytest.mark.skipif(shutil.which("opa") is None, reason="opa binary not on PATH")
def test_opa_unit_tests_pass() -> None:
    res = subprocess.run(["opa", "test", str(OPA_DIR), "-v"], capture_output=True, text=True, timeout=120, check=False)
    assert res.returncode == 0, res.stdout + res.stderr
