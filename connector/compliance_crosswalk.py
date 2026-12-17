"""Deterministic regulatory & assurance compliance crosswalks (`connector/compliance_crosswalk.py`).

Maps failing and evaluated AI-SPM benchmark findings (OWASP Agentic ASI, OWASP LLM,
MITRE ATLAS, and cloud rule semantics) across Azure, AWS, and GCP to:
  - EU AI Act (`eu_ai_act`)
  - NIST AI RMF (`nist_ai_rmf`)
  - ISO/IEC 42001 (`iso_42001`)
  - SOC 2 / ISO 27001 / HIPAA / DPDP (`privacy_and_assurance`)
"""

from __future__ import annotations

from typing import Any, Protocol


class _FindingProto(Protocol):
    rule_id: str
    passed: bool
    owasp_llm: list[str]
    owasp_agentic: list[str]
    mitre_atlas: list[str]
    compliance_frameworks: dict[str, list[str]]


class _WorkloadProto(Protocol):
    name: str
    cloud: str
    findings: list[Any]


class _SummaryProto(Protocol):
    scanned_at: str
    workloads: list[Any]


EU_AI_ACT_CATALOG: dict[str, dict[str, str]] = {
    "Art.9": {
        "title": "Risk management system & continuous hazard mitigation",
        "url": "https://eur-lex.europa.eu/eli/reg/2024/1689/oj#art_9",
    },
    "Art.10": {
        "title": "Data and data governance (PII, training & retrieval hygiene)",
        "url": "https://eur-lex.europa.eu/eli/reg/2024/1689/oj#art_10",
    },
    "Art.12": {
        "title": "Record-keeping & automatic traceability logging",
        "url": "https://eur-lex.europa.eu/eli/reg/2024/1689/oj#art_12",
    },
    "Art.13": {
        "title": "Transparency, asset registration & provenance information",
        "url": "https://eur-lex.europa.eu/eli/reg/2024/1689/oj#art_13",
    },
    "Art.14": {
        "title": "Human oversight & intervention controls (HITL)",
        "url": "https://eur-lex.europa.eu/eli/reg/2024/1689/oj#art_14",
    },
    "Art.15": {
        "title": "Accuracy, robustness, least-privilege identity & cybersecurity",
        "url": "https://eur-lex.europa.eu/eli/reg/2024/1689/oj#art_15",
    },
    "Art.50": {
        "title": "Transparency obligations for generative AI & interactive systems",
        "url": "https://eur-lex.europa.eu/eli/reg/2024/1689/oj#art_50",
    },
}

NIST_AI_RMF_CATALOG: dict[str, dict[str, str]] = {
    "GOVERN-1.2": {
        "title": "Trustworthy AI accountability, ownership tags & governance policies",
        "url": "https://airc.nist.gov/RMF/govern#GOVERN-1.2",
    },
    "GOVERN-1.4": {
        "title": "Documented AI inventory, lifecycle & oversight cadence",
        "url": "https://airc.nist.gov/RMF/govern#GOVERN-1.4",
    },
    "MAP-1.1": {
        "title": "Context & intended-use mapping for all AI deployments",
        "url": "https://airc.nist.gov/RMF/map#MAP-1.1",
    },
    "MAP-3.5": {
        "title": "Human oversight, intervention & role definition",
        "url": "https://airc.nist.gov/RMF/map#MAP-3.5",
    },
    "MAP-5.1": {
        "title": "Impact and third-party model/endpoint dependency characterization",
        "url": "https://airc.nist.gov/RMF/map#MAP-5.1",
    },
    "MEASURE-2.5": {
        "title": "Telemetry, validity & drift monitoring of deployed AI models",
        "url": "https://airc.nist.gov/RMF/measure#MEASURE-2.5",
    },
    "MEASURE-2.6": {
        "title": "Security, prompt injection & boundary-testing evaluation",
        "url": "https://airc.nist.gov/RMF/measure#MEASURE-2.6",
    },
    "MEASURE-2.7": {
        "title": "Runtime safety, toxicity, content-safety & guardrail evaluation",
        "url": "https://airc.nist.gov/RMF/measure#MEASURE-2.7",
    },
    "MANAGE-1.3": {
        "title": "Prioritized mitigation of high-risk AI findings & misconfigurations",
        "url": "https://airc.nist.gov/RMF/manage#MANAGE-1.3",
    },
    "MANAGE-2.4": {
        "title": "Mechanisms to safely interrupt, contain or halt autonomous actions",
        "url": "https://airc.nist.gov/RMF/manage#MANAGE-2.4",
    },
    "MANAGE-4.1": {
        "title": "Post-deployment monitoring, audit logging & anomaly response",
        "url": "https://airc.nist.gov/RMF/manage#MANAGE-4.1",
    },
}

ISO_42001_CATALOG: dict[str, dict[str, str]] = {
    "A.4.2": {
        "title": "AI system inventory, resource identification & organizational ownership",
        "url": "https://www.iso.org/standard/81230.html#A.4.2",
    },
    "A.6.2.6": {
        "title": "AI system operation, guardrails & safe tool execution controls",
        "url": "https://www.iso.org/standard/81230.html#A.6.2.6",
    },
    "A.6.2.8": {
        "title": "Event logging, diagnostic trails & AI activity monitoring",
        "url": "https://www.iso.org/standard/81230.html#A.6.2.8",
    },
    "A.7.4": {
        "title": "Data quality, PII protection & retrieval source governance",
        "url": "https://www.iso.org/standard/81230.html#A.7.4",
    },
    "A.8.2": {
        "title": "External provider, third-party model & API dependency controls",
        "url": "https://www.iso.org/standard/81230.html#A.8.2",
    },
    "A.9.2": {
        "title": "Human-in-the-loop oversight & approval gates for impactful operations",
        "url": "https://www.iso.org/standard/81230.html#A.9.2",
    },
    "A.9.3": {
        "title": "Responsible use, abuse prevention & agentic loop bounds",
        "url": "https://www.iso.org/standard/81230.html#A.9.3",
    },
}

PRIVACY_AND_ASSURANCE_CATALOG: dict[str, dict[str, str]] = {
    "SOC2-CC6.1": {
        "title": "Logical access security, least-privilege IAM & credential hygiene",
        "url": "https://www.aicpa-cima.com/resources/landing/system-and-organization-controls-soc-suite-of-services#CC6.1",
    },
    "SOC2-CC7.2": {
        "title": "System monitoring, anomaly detection & security event logging",
        "url": "https://www.aicpa-cima.com/resources/landing/system-and-organization-controls-soc-suite-of-services#CC7.2",
    },
    "ISO27001-A.8.2": {
        "title": "Privileged access rights & strong identity authentication",
        "url": "https://www.iso.org/standard/27001#A.8.2",
    },
    "ISO27001-A.8.15": {
        "title": "Logging of security-relevant events and inference access trails",
        "url": "https://www.iso.org/standard/27001#A.8.15",
    },
    "HIPAA-164.312(a)(1)": {
        "title": "Technical access controls & ePHI/PII boundary enforcement",
        "url": "https://www.ecfr.gov/current/title-45/section-164.312#a.1",
    },
    "HIPAA-164.312(b)": {
        "title": "Audit controls recording and examining system activity",
        "url": "https://www.ecfr.gov/current/title-45/section-164.312#b",
    },
    "DPDP-Sec.8(5)": {
        "title": "Reasonable security safeguards to prevent personal data breach",
        "url": "https://www.meity.gov.in/content/digital-personal-data-protection-act-2023#sec8",
    },
}

FRAMEWORK_CATALOGS: dict[str, dict[str, dict[str, str]]] = {
    "eu_ai_act": EU_AI_ACT_CATALOG,
    "nist_ai_rmf": NIST_AI_RMF_CATALOG,
    "iso_42001": ISO_42001_CATALOG,
    "privacy_and_assurance": PRIVACY_AND_ASSURANCE_CATALOG,
}

_ALL_CONTROL_URLS: dict[str, str] = {
    cid: meta["url"]
    for cat in FRAMEWORK_CATALOGS.values()
    for cid, meta in cat.items()
}


def compliance_control_url(control_id: str) -> str | None:
    """Return canonical reference URL for a regulatory/assurance control ID, if known."""
    return _ALL_CONTROL_URLS.get(str(control_id or "").strip())


def resolve_compliance_frameworks(
    *,
    owasp_agentic: list[str] | tuple[str, ...],
    owasp_llm: list[str] | tuple[str, ...],
    mitre_atlas: list[str] | tuple[str, ...],
    rule_id: str = "",
) -> dict[str, list[str]]:
    """Deterministically map OWASP ASI/LLM, MITRE ATLAS, and rule semantics to regulatory frameworks."""
    asi = {str(x).strip().upper() for x in owasp_agentic if str(x).strip()}
    llm = {str(x).strip().upper() for x in owasp_llm if str(x).strip()}
    atlas = {str(x).strip().upper() for x in mitre_atlas if str(x).strip()}
    rid = str(rule_id or "").strip().upper()

    eu: set[str] = set()
    nist: set[str] = set()
    iso42: set[str] = set()
    priv: set[str] = set()

    # Baseline risk management whenever any failing or security tag is present.
    if asi or llm or atlas or (rid and "SAFE" not in rid):
        eu.add("Art.9")
        nist.add("MANAGE-1.3")

    # Prompt injection, goal hijack, input manipulation, RAI / guardrails.
    if (
        "ASI01" in asi
        or "LLM01" in llm
        or "LLM05" in llm
        or "LLM07" in llm
        or "AML.T0051" in atlas
        or "GOAL-HIJACK" in rid
        or "GUARDRAIL" in rid
        or "MODEL-ARMOR" in rid
    ):
        eu.update({"Art.15", "Art.50"})
        nist.update({"MEASURE-2.6", "MEASURE-2.7"})
        iso42.add("A.6.2.6")

    # Dangerous tools, sandbox escape, multi-agent propagation, unbounded loops.
    if (
        asi & {"ASI02", "ASI05", "ASI07", "ASI08"}
        or "LLM10" in llm
        or atlas & {"AML.T0034", "AML.T0061"}
        or any(k in rid for k in ("DANGEROUS-TOOLS", "INTER-AGENT", "RUNAWAY-LOOP", "BYPASS"))
    ):
        eu.add("Art.15")
        nist.update({"MEASURE-2.6", "MANAGE-2.4"})
        iso42.update({"A.6.2.6", "A.9.3"})

    # Human oversight / HITL gaps.
    if "ASI09" in asi or "NO-HITL" in rid or "HITL" in rid:
        eu.add("Art.14")
        nist.update({"MAP-3.5", "MANAGE-2.4"})
        iso42.add("A.9.2")

    # Identity, over-privileged RBAC/IAM, static local keys, public exposure, secrets.
    if (
        "ASI03" in asi
        or "ASI04" in asi
        or "LLM06" in llm
        or "AML.T0012" in atlas
        or any(
            k in rid
            for k in (
                "RBAC",
                "IAM",
                "LOCAL-KEY",
                "KEY",
                "PUBLIC",
                "SECRET",
                "AUTH",
                "POLICY",
                "DEFAULT-SA",
                "UNRESTRICTED",
                "INGRESS",
            )
        )
    ):
        eu.add("Art.15")
        nist.update({"GOVERN-1.2", "MANAGE-1.3"})
        iso42.add("A.6.2.6")
        priv.update({"SOC2-CC6.1", "ISO27001-A.8.2", "HIPAA-164.312(a)(1)"})

    # PII, sensitive data disclosure, data governance, poisoning/supply chain.
    if (
        "ASI06" in asi
        or "LLM02" in llm
        or "LLM03" in llm
        or "LLM04" in llm
        or any(k in rid for k in ("PII", "DATA", "SENSITIVE", "PROMPT-DIGEST"))
    ):
        eu.add("Art.10")
        nist.update({"MAP-5.1", "MEASURE-2.5"})
        iso42.add("A.7.4")
        priv.update({"DPDP-Sec.8(5)", "HIPAA-164.312(a)(1)", "SOC2-CC6.1"})

    # Telemetry, audit/invocation logging, blindspots, drift monitors.
    if (
        "ASI10" in asi
        or "AML.T0040" in atlas
        or any(
            k in rid
            for k in (
                "DIAGNOSTIC",
                "LOG",
                "LOGGING",
                "BLINDSPOT",
                "TELEMETRY",
                "DATA-COLLECTION",
                "DRIFT-MONITOR",
                "DNS",
            )
        )
    ):
        eu.add("Art.12")
        nist.update({"MEASURE-2.5", "MANAGE-4.1"})
        iso42.add("A.6.2.8")
        priv.update({"SOC2-CC7.2", "ISO27001-A.8.15", "HIPAA-164.312(b)"})

    # Shadow AI, untagged/unowned assets, external gateways/MCP, third-party endpoints.
    if (
        "ASI10" in asi
        or "AML.T0048" in atlas
        or any(k in rid for k in ("SHADOW", "UNTAGGED", "EGRESS", "MCP", "BYPASS", "BASELINE"))
    ):
        eu.update({"Art.13", "Art.50"})
        nist.update({"GOVERN-1.2", "GOVERN-1.4", "MAP-1.1", "MAP-5.1"})
        iso42.update({"A.4.2", "A.8.2"})

    return {
        "eu_ai_act": sorted(eu, key=lambda c: (c not in EU_AI_ACT_CATALOG, c)),
        "nist_ai_rmf": sorted(nist),
        "iso_42001": sorted(iso42),
        "privacy_and_assurance": sorted(priv),
    }


def merge_compliance_frameworks(items: list[dict[str, list[str]]]) -> dict[str, list[str]]:
    """Merge per-finding framework control mappings into deduplicated sorted lists."""
    merged: dict[str, set[str]] = {k: set() for k in FRAMEWORK_CATALOGS}
    for item in items:
        for fw in merged:
            for cid in item.get(fw) or []:
                clean = str(cid or "").strip()
                if clean:
                    merged[fw].add(clean)
    return {fw: sorted(vals) for fw, vals in merged.items()}


def workload_compliance_frameworks(workload: _WorkloadProto) -> dict[str, list[str]]:
    """Aggregate regulatory & assurance control IDs from a workload's failing findings."""
    failing_maps: list[dict[str, list[str]]] = []
    for f in workload.findings:
        if f.passed:
            continue
        cmap = getattr(f, "compliance_frameworks", None)
        if not cmap:
            cmap = resolve_compliance_frameworks(
                owasp_agentic=list(f.owasp_agentic),
                owasp_llm=list(f.owasp_llm),
                mitre_atlas=list(f.mitre_atlas),
                rule_id=f.rule_id,
            )
        failing_maps.append(cmap)
    return merge_compliance_frameworks(failing_maps)


def build_compliance_summary(summary: _SummaryProto, *, cloud: str | None = None) -> dict[str, Any]:
    """Build per-framework pass/fail status across workloads (optionally filtered by cloud)."""
    wanted = cloud.strip().lower() if cloud else None
    workloads = [
        w for w in summary.workloads
        if wanted is None or str(getattr(w, "cloud", "azure") or "azure").lower() == wanted
    ]

    failing_by_control: dict[str, dict[str, list[str]]] = {
        fw: {cid: [] for cid in cat} for fw, cat in FRAMEWORK_CATALOGS.items()
    }
    for w in workloads:
        w_map = workload_compliance_frameworks(w)
        for fw, cids in w_map.items():
            for cid in cids:
                fw_map = failing_by_control.setdefault(fw, {})
                names = fw_map.setdefault(cid, [])
                if w.name not in names:
                    names.append(w.name)

    all_names = [w.name for w in workloads]
    frameworks_out: dict[str, dict[str, Any]] = {}
    total_controls = 0
    total_passing = 0
    for fw, cat in FRAMEWORK_CATALOGS.items():
        controls_out: list[dict[str, Any]] = []
        fw_passing = 0
        for cid, meta in cat.items():
            failing = sorted(failing_by_control[fw].get(cid, []))
            passing = [n for n in all_names if n not in set(failing)]
            status = "FAIL" if failing else "PASS"
            if status == "PASS":
                fw_passing += 1
            controls_out.append(
                {
                    "control_id": cid,
                    "title": meta["title"],
                    "url": meta["url"],
                    "status": status,
                    "failing_workloads": failing,
                    "passing_workloads": passing,
                }
            )
        total_controls += len(cat)
        total_passing += fw_passing
        frameworks_out[fw] = {
            "total_controls": len(cat),
            "passing_controls": fw_passing,
            "failing_controls": len(cat) - fw_passing,
            "coverage_pct": round((fw_passing / len(cat)) * 100.0, 1) if cat else 100.0,
            "controls": controls_out,
        }

    return {
        "scanned_at": summary.scanned_at,
        "cloud_filter": wanted or "all",
        "workloads_evaluated": len(workloads),
        "total_controls": total_controls,
        "passing_controls": total_passing,
        "overall_compliance_pct": round((total_passing / total_controls) * 100.0, 1) if total_controls else 100.0,
        "frameworks": frameworks_out,
    }
