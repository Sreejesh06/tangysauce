"""
AI Passport exports: JSON (the model itself), Markdown and a self-contained printable one-page HTML (use the browser's Print -> PDF).

Everything rendered is already redacted at the source (central redactor), is escaped for HTML, and is passed through the text
redactor once more as a last line of defence. Names, ids, booleans and counts only.
"""

from __future__ import annotations

import html
import json
from typing import Any

from normalizer import AIPassport
from redactor import redact_sensitive_text

_SECTIONS: list[tuple[str, str]] = [
    ("owner", "Owner & lifecycle"),
    ("purpose_and_autonomy", "Purpose & autonomy"),
    ("model", "Model"),
    ("permissions", "Permissions & credentials"),
    ("tools_and_mcp", "Tools & MCP"),
    ("data_access", "Data access"),
    ("context_and_memory", "Context & memory"),
    ("agent_loop", "Agent loop"),
    ("cost", "Cost"),
    ("latency", "Latency"),
    ("risk", "Risk"),
    ("classification_evidence", "Classification evidence"),
    ("network", "Network"),
    ("observability", "Observability coverage"),
    ("controls", "Controls"),
    ("lineage", "Lineage"),
    ("cloud_specific", "Cloud specific"),
    ("field_completeness", "Common Asset Record completeness"),
]


def _clean(text: str) -> str:
    return redact_sensitive_text(text)[0]


def _scalar(v: Any) -> str:
    if isinstance(v, bool):
        return "yes" if v else "no"
    if v is None or v == "":
        return "-"
    if isinstance(v, (dict, list)):
        return json.dumps(v, default=str, sort_keys=True)
    return str(v)


def _items(section: Any) -> list[tuple[str, Any]]:
    return list(section.items()) if isinstance(section, dict) else []


def passport_to_markdown(p: AIPassport) -> str:
    d = p.model_dump()
    gov = str(getattr(p, "governance_state", "") or "").strip()
    gov_part = f"  ·  governance {gov}" if gov else ""
    lines = [f"# AI Passport: {p.name}", "", f"- Passport: `{p.passport_id}`  (schema v{p.schema_version})",
             f"- Asset: `{p.asset_id}`", f"- Classification: **{p.classification}**  ·  kind {p.workload_kind}  ·  status {p.validation_status}{gov_part}", ""]
    for key, title in _SECTIONS:
        sec = d.get(key)
        if not sec:
            continue
        lines += [f"## {title}", ""]
        for k, v in _items(sec):
            lines.append(f"- **{k}**: {_scalar(v)}")
        lines.append("")
    if p.telemetry_sources:
        lines += ["## Telemetry sources", "", ", ".join(p.telemetry_sources), ""]
    return _clean("\n".join(lines))


_CSS = """
body{font:13px/1.45 system-ui,Segoe UI,Arial,sans-serif;color:#0f172a;margin:24px;max-width:960px}
h1{font-size:20px;margin:0 0 4px}h2{font-size:13px;text-transform:uppercase;letter-spacing:.06em;color:#475569;margin:0 0 6px;border-bottom:1px solid #e2e8f0;padding-bottom:3px}
.meta{color:#475569;margin-bottom:14px}.badge{display:inline-block;border:1px solid #cbd5e1;border-radius:999px;padding:1px 8px;margin-right:6px;font-size:11px}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:14px}section{break-inside:avoid;margin-bottom:10px}
dl{margin:0;display:grid;grid-template-columns:max-content 1fr;gap:2px 10px}dt{color:#64748b}dd{margin:0;word-break:break-word}
@media print{body{margin:8mm}a{color:inherit}}
"""


def passport_to_html(p: AIPassport) -> str:
    d = p.model_dump()
    gov = str(getattr(p, "governance_state", "") or "").strip()
    gov_badge = f"<span class='badge'>{html.escape(gov)}</span>" if gov else ""
    parts = [f"<!doctype html><html><head><meta charset='utf-8'><title>AI Passport - {html.escape(p.name)}</title><style>{_CSS}</style></head><body>",
             f"<h1>AI Passport: {html.escape(p.name)}</h1>",
             f"<div class='meta'><span class='badge'>{html.escape(p.classification)}</span><span class='badge'>{html.escape(p.workload_kind)}</span>"
             f"<span class='badge'>{html.escape(p.validation_status)}</span>{gov_badge}<span class='badge'>schema v{html.escape(p.schema_version)}</span><br>"
             f"{html.escape(p.passport_id)} &middot; {html.escape(p.asset_id)}</div><div class='grid'>"]
    for key, title in _SECTIONS:
        sec = d.get(key)
        if not sec:
            continue
        rows = "".join(f"<dt>{html.escape(str(k))}</dt><dd>{html.escape(_scalar(v))}</dd>" for k, v in _items(sec))
        parts.append(f"<section><h2>{html.escape(title)}</h2><dl>{rows}</dl></section>")
    parts.append("</div>")
    if p.telemetry_sources:
        parts.append(f"<p class='meta'>Telemetry sources: {html.escape(', '.join(p.telemetry_sources))}</p>")
    parts.append("</body></html>")
    return _clean("".join(parts))
