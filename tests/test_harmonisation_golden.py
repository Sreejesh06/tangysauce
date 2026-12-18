"""Harmonisation guard: the normalizer's Azure and AWS output must stay byte-identical across refactors (additive changes only)."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from config import ROOT_DIR
import golden_support as g

GOLDEN = Path(__file__).parent / "golden"


@pytest.mark.parametrize("name,fn", [("azure", g.azure_summary), ("aws", g.aws_summary)])
def test_normalizer_output_matches_golden(name, fn, monkeypatch):
    monkeypatch.delenv("AISPM_DEMO_INCLUDE_AWS", raising=False)
    monkeypatch.setenv("CONNECTOR_LOCAL_REPO_PATH", str(ROOT_DIR))
    expected = json.loads((GOLDEN / f"normalizer_{name}.json").read_text(encoding="utf-8"))
    actual = g.snapshot(fn())
    # Additive fields are allowed: every golden key/value must still be present and equal.
    assert _subset(expected, actual) == [], "normalizer output for %s changed" % name


def _subset(exp, act, path="$"):
    diffs = []
    if isinstance(exp, dict):
        if not isinstance(act, dict):
            return [f"{path}: expected object"]
        for k, v in exp.items():
            if k not in act:
                diffs.append(f"{path}.{k}: missing")
            else:
                diffs += _subset(v, act[k], f"{path}.{k}")
    elif isinstance(exp, list):
        if not isinstance(act, list) or len(act) != len(exp):
            return [f"{path}: list length changed"]
        for i, (e, a) in enumerate(zip(exp, act)):
            diffs += _subset(e, a, f"{path}[{i}]")
    elif exp != act:
        diffs.append(f"{path}: {exp!r} != {act!r}")
    return diffs[:10]
