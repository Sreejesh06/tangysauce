"""Unit tests for customer AI register import parsing, normalization, and final registry export."""

from __future__ import annotations

import csv
import io
import json
import sys
from pathlib import Path

import pytest

CONNECTOR_DIR = Path(__file__).resolve().parent.parent / "connector"
if str(CONNECTOR_DIR) not in sys.path:
    sys.path.insert(0, str(CONNECTOR_DIR))

from registry_import import (  # noqa: E402
    EXPORT_COLUMNS,
    MAX_IMPORT_BYTES,
    MAX_IMPORT_ROWS,
    ImportFormatError,
    ImportTooLarge,
    build_final_registry_rows,
    export_final_registry,
    normalize_entry,
    parse_registry_import,
)


# ---------------------------------------------------------------------------
# 1. Column mapping & value normalization
# ---------------------------------------------------------------------------


def test_column_mapping_from_messy_headers() -> None:
    csv_text = (
        "System Name,sys_id,Cloud Provider,Subscription ID,ARM ID,Resource Type,"
        "Location,Env,Owner Email,Business-Unit,Approval Status,Foundation Model,"
        "Use Case,Risk Tier,Data Sensitivity,Cost Centre,Jira,Vendor\n"
        "Claims Copilot,CMDB-42,Microsoft Azure,sub-001,"
        "/subscriptions/sub-001/resourceGroups/rg-ai/providers/Microsoft.CognitiveServices/accounts/claims-ai,"
        "Microsoft.CognitiveServices/accounts,eastus,prod,alice@acme.com,Claims Ops,"
        "Production,gpt-4o,Triage incoming insurance claims,High,Confidential,CC-401,AI-102,Azure OpenAI\n"
    )
    res = parse_registry_import("csv", csv_text, filename="ai-register.csv")

    assert res["row_count"] == 1
    assert res["accepted_count"] == 1
    assert res["rejected_count"] == 0
    assert res["unknown_columns"] == []
    assert res.row_count == 1
    assert res.accepted_count == 1
    assert res.rejected_count == 0
    assert res.unknown_columns == []
    assert json.loads(json.dumps(res))["row_count"] == 1
    assert res["column_mapping"]["System Name"] == "name"
    assert res["column_mapping"]["Owner Email"] == "owner"
    assert res["column_mapping"]["ARM ID"] == "resource_id"
    assert res["column_mapping"]["Approval Status"] == "declared_status"
    assert res["column_mapping"]["Business-Unit"] == "team"
    assert res["column_mapping"]["Cost Centre"] == "cost_center"
    assert res["column_mapping"]["Jira"] == "external_ticket_ref"

    row = res["rows"][0]
    assert row["errors"] == []
    assert row["warnings"] == []
    entry = row["entry"]
    assert entry["name"] == "Claims Copilot"
    assert entry["external_id"] == "CMDB-42"
    assert entry["cloud"] == "azure"
    assert entry["account_ref"] == "sub-001"
    assert entry["resource_id"].endswith("/accounts/claims-ai")
    assert entry["resource_type"] == "Microsoft.CognitiveServices/accounts"
    assert entry["region"] == "eastus"
    assert entry["environment"] == "prod"
    assert entry["owner"] == "alice@acme.com"
    assert entry["team"] == "Claims Ops"
    assert entry["declared_status"] == "approved"
    assert entry["model"] == "gpt-4o"
    assert entry["business_purpose"] == "Triage incoming insurance claims"
    assert entry["criticality"] == "High"
    assert entry["data_classification"] == "Confidential"
    assert entry["cost_center"] == "CC-401"
    assert entry["external_ticket_ref"] == "AI-102"
    assert entry["platform"] == "Azure OpenAI"


@pytest.mark.parametrize(
    ("raw_status", "expected_status", "expect_warning"),
    [
        ("approved", "approved", False),
        ("Approve", "approved", False),
        ("PRODUCTION", "approved", False),
        ("Live", "approved", False),
        ("in use", "approved", False),
        ("in_use", "approved", False),
        ("rejected", "rejected", False),
        ("Denied", "rejected", False),
        ("Not Approved", "rejected", False),
        ("blocked", "rejected", False),
        ("retired", "retired", False),
        ("Decommissioned", "retired", False),
        ("deprecated", "retired", False),
        ("Sunset", "retired", False),
        ("planned", "planned", False),
        ("Proposed", "planned", False),
        ("In Development", "planned", False),
        ("pilot", "planned", False),
        ("POC", "planned", False),
        ("active", "active", False),
        ("under review", "under_review", False),
        ("under_review", "under_review", False),
        ("Pending", "under_review", False),
        ("In Review", "under_review", False),
        ("submitted", "under_review", False),
        ("", "", False),
        ("experimental-maybe", "", True),
    ],
)
def test_status_value_mapping_table(
    raw_status: str, expected_status: str, expect_warning: bool
) -> None:
    entry, errors, warnings = normalize_entry({"name": "Bot", "declared_status": raw_status})
    assert errors == []
    assert entry["declared_status"] == expected_status
    if expect_warning:
        assert len(warnings) == 1
    else:
        assert warnings == []


def test_cloud_value_mapping_and_offcloud_platform_fallback() -> None:
    azure_entry, _, _ = normalize_entry({"name": "A", "cloud": "Microsoft Azure"})
    aws_entry, _, _ = normalize_entry({"name": "B", "cloud": "Amazon Web Services"})
    gcp_entry, _, _ = normalize_entry({"name": "C", "cloud": "Google Cloud"})
    saas_entry, _, _ = normalize_entry({"name": "D", "cloud": "ChatGPT Enterprise"})
    saas_explicit, _, _ = normalize_entry(
        {"name": "E", "cloud": "SaaS", "platform": "Claude for Work"}
    )

    assert azure_entry["cloud"] == "azure"
    assert aws_entry["cloud"] == "aws"
    assert gcp_entry["cloud"] == "gcp"
    assert saas_entry["cloud"] == ""
    assert saas_entry["platform"] == "ChatGPT Enterprise"
    assert saas_explicit["cloud"] == ""
    assert saas_explicit["platform"] == "Claude for Work"


# ---------------------------------------------------------------------------
# 2. CSV (BOM + semicolon) and JSON (list, {"entries"}, CycloneDX components)
# ---------------------------------------------------------------------------


def test_csv_utf8_bom_and_semicolon_delimiter() -> None:
    csv_text = (
        "\ufeffName;Owner Email;Approval Status;Business-Unit;Provider\n"
        "Support Agent;ops@acme.com;In Use;Customer Care;AWS\n"
        "Finance Assistant;fin@acme.com;Pending;Finance;GCP\n"
    )
    res = parse_registry_import("csv", csv_text, filename="eu-export.csv")

    assert res["row_count"] == 2
    assert res["accepted_count"] == 2
    assert res["rejected_count"] == 0
    assert res["unknown_columns"] == []
    assert "Name" in res["column_mapping"]
    assert res["rows"][0]["entry"]["name"] == "Support Agent"
    assert res["rows"][0]["entry"]["owner"] == "ops@acme.com"
    assert res["rows"][0]["entry"]["declared_status"] == "approved"
    assert res["rows"][0]["entry"]["team"] == "Customer Care"
    assert res["rows"][0]["entry"]["cloud"] == "aws"
    assert res["rows"][1]["entry"]["declared_status"] == "under_review"
    assert res["rows"][1]["entry"]["cloud"] == "gcp"


def test_json_list_and_entries_wrapper() -> None:
    raw_list = json.dumps(
        [
            {"AI System": "Fraud Detector", "Owner Email": "ml@acme.com", "Status": "Live", "Cloud": "AWS"},
            {"AI System": "HR Helper", "Owner Email": "hr@acme.com", "Status": "Pilot", "Cloud": "ChatGPT"},
        ]
    )
    res_list = parse_registry_import("json", raw_list, filename="list.json")
    assert res_list["row_count"] == 2
    assert res_list["accepted_count"] == 2
    assert res_list["rows"][0]["entry"]["name"] == "Fraud Detector"
    assert res_list["rows"][0]["entry"]["declared_status"] == "approved"
    assert res_list["rows"][1]["entry"]["cloud"] == ""
    assert res_list["rows"][1]["entry"]["platform"] == "ChatGPT"

    raw_wrapped = json.dumps(
        {
            "entries": [
                {"name": "Ticket Router", "owner": "sre@acme.com", "decision": "Denied", "cloud": "Azure"}
            ]
        }
    )
    res_wrapped = parse_registry_import("json", raw_wrapped, filename="wrapped.json")
    assert res_wrapped["row_count"] == 1
    assert res_wrapped["accepted_count"] == 1
    assert res_wrapped["rows"][0]["entry"]["declared_status"] == "rejected"


def test_json_cyclonedx_aibom_components() -> None:
    planted = "SECRET_PROMPT_CYCLONEDX_DO_NOT_STORE_7741"
    cdx = json.dumps(
        {
            "bomFormat": "CycloneDX",
            "specVersion": "1.7",
            "components": [
                {
                    "type": "application",
                    "bom-ref": "azure:sub-1:billing-agent",
                    "name": "Billing Agent",
                    "group": "Billing Team",
                    "description": "Answers invoice questions",
                    "properties": [
                        {"name": "aispm:owner", "value": "billing@acme.com"},
                        {"name": "aispm:status", "value": "approved"},
                        {"name": "aispm:cloud", "value": "azure"},
                        {"name": "aispm:tenant_ref", "value": "sub-1"},
                        {"name": "aispm:system_prompt", "value": planted},
                    ],
                }
            ],
        }
    )
    res = parse_registry_import("json", cdx, filename="aibom.json")

    assert res["row_count"] == 1
    assert res["accepted_count"] == 1
    entry = res["rows"][0]["entry"]
    assert entry["name"] == "Billing Agent"
    assert entry["external_id"] == "azure:sub-1:billing-agent"
    assert entry["owner"] == "billing@acme.com"
    assert entry["declared_status"] == "approved"
    assert entry["cloud"] == "azure"
    assert entry["account_ref"] == "sub-1"
    assert entry["team"] == "Billing Team"
    assert entry["business_purpose"] == "Answers invoice questions"
    assert "aispm:system_prompt" in res["unknown_columns"]
    assert planted not in json.dumps(res)


# ---------------------------------------------------------------------------
# 3. Unknown column privacy, limits, format errors, validation, duplicates
# ---------------------------------------------------------------------------


def test_unknown_column_system_prompt_never_appears_in_result() -> None:
    planted_secret = "PLANTED_SYSTEM_PROMPT_SECRET_99182_NEVER_STORE"
    csv_text = (
        "Name,Owner Email,System Prompt\n"
        f"Support Bot,alice@acme.com,{planted_secret}\n"
    )
    csv_res = parse_registry_import("csv", csv_text, filename="sheet.csv")
    assert csv_res["accepted_count"] == 1
    assert "System Prompt" in csv_res["unknown_columns"]
    assert planted_secret not in json.dumps(csv_res)

    json_text = json.dumps(
        [{"name": "Support Bot", "owner": "alice@acme.com", "System Prompt": planted_secret}]
    )
    json_res = parse_registry_import("json", json_text, filename="sheet.json")
    assert json_res["accepted_count"] == 1
    assert "System Prompt" in json_res["unknown_columns"]
    assert planted_secret not in json.dumps(json_res)


def test_import_too_large_for_over_20000_rows_and_over_5mb() -> None:
    # Over 20,000 rows in CSV
    header = "name\n"
    too_many_csv = header + "".join(f"a{i}\n" for i in range(MAX_IMPORT_ROWS + 1))
    assert len(too_many_csv.encode("utf-8")) < MAX_IMPORT_BYTES
    with pytest.raises(ImportTooLarge):
        parse_registry_import("csv", too_many_csv)

    # Over 20,000 rows in JSON
    too_many_json = json.dumps([{"name": f"b{i}"} for i in range(MAX_IMPORT_ROWS + 1)])
    assert len(too_many_json.encode("utf-8")) < MAX_IMPORT_BYTES
    with pytest.raises(ImportTooLarge):
        parse_registry_import("json", too_many_json)

    # Over 5 MB content size
    huge = "name\n" + ("x" * (MAX_IMPORT_BYTES + 10))
    with pytest.raises(ImportTooLarge):
        parse_registry_import("csv", huge)


def test_import_format_errors() -> None:
    with pytest.raises(ImportFormatError):
        parse_registry_import("xlsx", "binary-placeholder")
    with pytest.raises(ImportFormatError):
        parse_registry_import("csv", "   \n  ")
    with pytest.raises(ImportFormatError):
        parse_registry_import("json", "{not valid json")
    with pytest.raises(ImportFormatError):
        parse_registry_import("json", json.dumps({"unexpected": []}))
    with pytest.raises(ImportFormatError):
        parse_registry_import("csv", "name,owner\nbot,a@b.com\x00bad\n")


def test_nameless_row_rejected_with_row_number_while_others_import() -> None:
    csv_text = (
        "Name,Owner Email\n"
        "Alpha Bot,a@acme.com\n"
        ",missing-name@acme.com\n"
        "Gamma Bot,g@acme.com\n"
    )
    res = parse_registry_import("csv", csv_text)
    assert res["row_count"] == 3
    assert res["accepted_count"] == 2
    assert res["rejected_count"] == 1

    bad_row = res["rows"][1]
    assert bad_row["row"] == 3
    assert bad_row["errors"]
    assert "3" in bad_row["errors"][0]
    assert res["rows"][0]["errors"] == []
    assert res["rows"][2]["errors"] == []


def test_in_file_duplicates_rejected() -> None:
    rows = [
        # 1. Duplicate external_id
        {"name": "Bot One", "external_id": "EXT-1", "cloud": "azure"},
        {"name": "Bot One Renamed", "external_id": "ext-1", "cloud": "azure"},
        # 2. Duplicate cloud + resource_id (case + trailing slash normalized)
        {
            "name": "Agent A",
            "external_id": "EXT-2",
            "cloud": "aws",
            "resource_id": "arn:aws:bedrock:us-east-1:111122223333:agent/A1/",
        },
        {
            "name": "Agent A Copy",
            "external_id": "EXT-3",
            "cloud": "AWS",
            "resource_id": "ARN:AWS:BEDROCK:US-EAST-1:111122223333:AGENT/a1",
        },
        # 3. Duplicate name + account_ref when both external_id and resource_id are empty
        {"name": "Portal Chat", "cloud": "gcp", "account_ref": "proj-1"},
        {"name": "portal chat", "cloud": "gcp", "account_ref": "PROJ-1"},
        # 4. Same name + account_ref allowed when distinct external_ids are provided
        {"name": "Shared Name", "external_id": "EXT-10", "account_ref": "sub-1"},
        {"name": "Shared Name", "external_id": "EXT-11", "account_ref": "sub-1"},
    ]
    res = parse_registry_import("json", json.dumps(rows))

    assert res["row_count"] == 8
    assert res["accepted_count"] == 5
    assert res["rejected_count"] == 3

    assert res["rows"][0]["errors"] == []
    assert res["rows"][1]["errors"] and "duplicate" in res["rows"][1]["errors"][0].lower()
    assert res["rows"][2]["errors"] == []
    assert res["rows"][3]["errors"] and "duplicate" in res["rows"][3]["errors"][0].lower()
    assert res["rows"][4]["errors"] == []
    assert res["rows"][5]["errors"] and "duplicate" in res["rows"][5]["errors"][0].lower()
    assert res["rows"][6]["errors"] == []
    assert res["rows"][7]["errors"] == []


def test_normalize_entry_sanitizes_control_chars_caps_lengths_and_drops_unknowns() -> None:
    entry, errors, warnings = normalize_entry(
        {
            "name": "  Bot\x00Name\x07\tHere  ",
            "owner": "a" * 700,
            "business_purpose": "p" * 2500,
            "System Prompt": "MUST_BE_DROPPED",
        }
    )
    assert errors == []
    assert warnings == []
    assert entry["name"] == "BotName Here"
    assert len(entry["owner"]) == 512
    assert len(entry["business_purpose"]) == 2000
    assert "System Prompt" not in entry
    assert "MUST_BE_DROPPED" not in json.dumps(entry)

    empty_entry, empty_errors, _ = normalize_entry({"owner": "alice@acme.com"})
    assert empty_entry["name"] == ""
    assert empty_errors


# ---------------------------------------------------------------------------
# 4. Final registry export (CSV formula neutralization, exact columns, JSON)
# ---------------------------------------------------------------------------


def test_export_csv_formula_injection_and_exact_column_order() -> None:
    expected_columns = (
        "source",
        "name",
        "cloud",
        "account_ref",
        "resource_id",
        "resource_type",
        "region",
        "owner",
        "team",
        "governance_state",
        "reconciliation_status",
        "declared_status",
        "model",
        "business_purpose",
        "criticality",
        "data_classification",
        "cost_center",
        "external_ticket_ref",
        "platform",
        "first_seen_at",
        "last_seen_at",
        "drift",
    )
    assert EXPORT_COLUMNS == expected_columns

    rows = [
        {
            "source": "imported",
            "name": '=HYPERLINK("http://evil.example","Click")',
            "cloud": "",
            "account_ref": "",
            "resource_id": "",
            "resource_type": "",
            "region": "",
            "owner": "@x",
            "team": "+1",
            "governance_state": "",
            "reconciliation_status": "DECLARED_EXTERNAL",
            "declared_status": "approved",
            "model": "-2",
            "business_purpose": "\tcmd",
            "criticality": "\rcmd",
            "data_classification": "Internal",
            "cost_center": "CC-1",
            "external_ticket_ref": "JIRA-1",
            "platform": "ChatGPT",
            "first_seen_at": "2026-12-01T00:00:00+00:00",
            "last_seen_at": "2026-12-02T00:00:00+00:00",
            "drift": "",
            "raw_evidence": "MUST_NOT_APPEAR_IN_EXPORT",
        }
    ]

    csv_out = export_final_registry(rows, "csv")
    parsed = list(csv.reader(io.StringIO(csv_out)))
    assert tuple(parsed[0]) == expected_columns

    data_row = dict(zip(parsed[0], parsed[1]))
    assert data_row["name"] == '\'=HYPERLINK("http://evil.example","Click")'
    assert data_row["team"] == "'+1"
    assert data_row["owner"] == "'@x"
    assert data_row["model"] == "'-2"
    assert data_row["business_purpose"] == "'\tcmd"
    assert data_row["criticality"] == "'\rcmd"
    assert data_row["data_classification"] == "Internal"
    assert "MUST_NOT_APPEAR_IN_EXPORT" not in csv_out


def test_build_final_registry_rows_and_json_export() -> None:
    records = [
        {
            "asset_id": "azure:sub-1:wl-1",
            "name": "claims-ai-live",
            "cloud": "azure",
            "account_ref": "sub-1",
            "resource_id": "/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.CognitiveServices/accounts/claims-ai",
            "resource_type": "Microsoft.CognitiveServices/accounts",
            "region": "eastus",
            "owner": "live-owner@acme.com",
            "team": "Claims",
            "governance_state": "REGISTERED",
            "models": ["gpt-4.1"],
            "first_seen_at": "2026-12-01T00:00:00+00:00",
            "last_seen_at": "2026-12-10T00:00:00+00:00",
        },
        {
            "asset_id": "aws:111122223333:shadow-1",
            "name": "rogue-agent",
            "cloud": "aws",
            "account_ref": "111122223333",
            "resource_id": "arn:aws:bedrock:us-east-1:111122223333:agent/rogue",
            "resource_type": "AWS::Bedrock::Agent",
            "region": "us-east-1",
            "owner": "",
            "team": "",
            "governance_state": "SHADOW",
            "models": ["claude-3-5-sonnet"],
            "first_seen_at": "2026-12-05T00:00:00+00:00",
            "last_seen_at": "2026-12-10T00:00:00+00:00",
        },
    ]
    entries = [
        {
            "entry_id": "e1",
            "name": "claims-ai",
            "cloud": "azure",
            "account_ref": "sub-1",
            "resource_id": "/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.CognitiveServices/accounts/claims-ai",
            "resource_type": "Microsoft.CognitiveServices/accounts",
            "region": "eastus",
            "owner": "decl-owner@acme.com",
            "team": "Claims Ops",
            "declared_status": "approved",
            "model": "gpt-4o",
            "business_purpose": "Claims triage",
            "criticality": "High",
            "data_classification": "Confidential",
            "cost_center": "CC-99",
            "external_ticket_ref": "TICKET-1",
            "platform": "",
            "created_at": "2026-11-20T00:00:00+00:00",
            "updated_at": "2026-11-20T00:00:00+00:00",
            "active": True,
        },
        {
            "entry_id": "e2",
            "name": "ChatGPT Enterprise",
            "cloud": "",
            "account_ref": "",
            "resource_id": "",
            "resource_type": "",
            "region": "",
            "owner": "it@acme.com",
            "team": "IT",
            "declared_status": "approved",
            "model": "gpt-4o",
            "business_purpose": "General productivity",
            "criticality": "Medium",
            "data_classification": "Internal",
            "cost_center": "CC-10",
            "external_ticket_ref": "TICKET-2",
            "platform": "ChatGPT Enterprise",
            "created_at": "2026-11-25T00:00:00+00:00",
            "updated_at": "2026-11-25T00:00:00+00:00",
            "active": True,
        },
        {
            "entry_id": "e3-inactive",
            "name": "Rolled Back Entry",
            "cloud": "",
            "declared_status": "approved",
            "active": False,
        },
    ]
    reconciliation_items = [
        {
            "kind": "record",
            "entry_id": "e1",
            "asset_id": "azure:sub-1:wl-1",
            "reconciliation_status": "MATCHED_WITH_DRIFT",
            "attribute_conflicts": [
                {"field": "owner", "declared": "decl-owner@acme.com", "observed": "live-owner@acme.com"},
                {"field": "model", "declared": "gpt-4o", "observed": "gpt-4.1"},
            ],
        },
        {
            "kind": "entry",
            "entry_id": "e1",
            "asset_id": "azure:sub-1:wl-1",
            "reconciliation_status": "MATCHED_WITH_DRIFT",
            "attribute_conflicts": [
                {"field": "owner", "declared": "decl-owner@acme.com", "observed": "live-owner@acme.com"},
                {"field": "model", "declared": "gpt-4o", "observed": "gpt-4.1"},
            ],
        },
        {
            "kind": "record",
            "entry_id": "",
            "asset_id": "aws:111122223333:shadow-1",
            "reconciliation_status": "OURS_ONLY",
            "attribute_conflicts": [],
        },
        {
            "kind": "entry",
            "entry_id": "e2",
            "asset_id": "",
            "reconciliation_status": "DECLARED_EXTERNAL",
            "attribute_conflicts": [],
        },
    ]

    final_rows = build_final_registry_rows(records, entries, reconciliation_items)
    assert len(final_rows) == 3

    by_source = {r["source"]: r for r in final_rows}
    assert set(by_source.keys()) == {"both", "discovered", "imported"}

    both = by_source["both"]
    assert both["name"] == "claims-ai-live"
    assert both["reconciliation_status"] == "MATCHED_WITH_DRIFT"
    assert both["governance_state"] == "REGISTERED"
    assert both["declared_status"] == "approved"
    assert both["business_purpose"] == "Claims triage"
    assert both["cost_center"] == "CC-99"
    assert both["drift"] == "owner;model"

    disc = by_source["discovered"]
    assert disc["name"] == "rogue-agent"
    assert disc["reconciliation_status"] == "OURS_ONLY"
    assert disc["governance_state"] == "SHADOW"

    imp = by_source["imported"]
    assert imp["name"] == "ChatGPT Enterprise"
    assert imp["reconciliation_status"] == "DECLARED_EXTERNAL"
    assert imp["platform"] == "ChatGPT Enterprise"

    json_out = export_final_registry(final_rows, "json")
    payload = json.loads(json_out)
    assert "rows" in payload
    assert len(payload["rows"]) == 3
    for exported_row in payload["rows"]:
        assert tuple(exported_row.keys()) == EXPORT_COLUMNS


# ---------------------------------------------------------------------------
# 5. Edge-case hardening: CycloneDX type, CSV headers/limits, whitespace formulas
# ---------------------------------------------------------------------------


def test_cyclonedx_component_type_is_not_mapped_to_resource_type() -> None:
    cdx = json.dumps(
        {
            "components": [
                {
                    "type": "machine-learning-model",
                    "name": "support-bot",
                    "bom-ref": "m1",
                    "properties": [
                        {"name": "aispm:cloud", "value": "azure"},
                        {"name": "aispm:account_ref", "value": "sub-1"},
                    ],
                }
            ]
        }
    )
    res = parse_registry_import("json", cdx, filename="aibom.json")
    assert res["accepted_count"] == 1
    assert res["rows"][0]["entry"]["resource_type"] == ""
    assert "type" not in res["column_mapping"]
    assert "type" not in res["unknown_columns"]


def test_csv_leading_blank_line_before_header() -> None:
    res = parse_registry_import("csv", "\nname,owner\nBot,a@x\n", filename="leading-blank.csv")
    assert res["row_count"] == 1
    assert res["accepted_count"] == 1
    assert res["rejected_count"] == 0
    assert res["rows"][0]["entry"]["name"] == "Bot"
    assert res["rows"][0]["entry"]["owner"] == "a@x"


def test_csv_large_cell_over_128kb_in_unknown_column() -> None:
    big = "x" * 200_000
    res = parse_registry_import("csv", f"name,prompt\nBot,{big}\n", filename="big-prompt.csv")
    assert res["row_count"] == 1
    assert res["accepted_count"] == 1
    assert res["rows"][0]["entry"]["name"] == "Bot"
    assert "prompt" in res["unknown_columns"]
    assert "x" * 1000 not in json.dumps(res)


def test_csv_quoted_newline_in_header_detects_semicolon_delimiter() -> None:
    # Header with quoted newline containing a comma, semicolon-delimited
    txt = '"Asset\nname, full";Owner;Team\nBot;o@x;Platform\n'
    res = parse_registry_import("csv", txt, filename="quoted-nl.csv")
    assert res["column_mapping"] == {"Owner": "owner", "Team": "team"}
    assert res["unknown_columns"] == ["Asset name, full"]

    # Quoted newline in a mapped header ("Asset\nname") accepts the row
    txt_mapped = '"Asset\nname";Owner;Team\nBot;o@x;Platform\n'
    res_mapped = parse_registry_import("csv", txt_mapped, filename="quoted-nl-mapped.csv")
    assert res_mapped["accepted_count"] == 1
    assert res_mapped["column_mapping"]["Asset name"] == "name"
    assert res_mapped["rows"][0]["entry"]["name"] == "Bot"
    assert res_mapped["rows"][0]["entry"]["owner"] == "o@x"
    assert res_mapped["rows"][0]["entry"]["team"] == "Platform"


def test_export_csv_formula_injection_with_leading_whitespace() -> None:
    csv_out = export_final_registry(
        [{"name": " =HYPERLINK(1)", "owner": "\n@x", "team": "  +1", "model": " -2"}],
        "csv",
    )
    parsed = list(csv.reader(io.StringIO(csv_out, newline="")))
    data_row = dict(zip(parsed[0], parsed[1]))
    assert data_row["name"] == "' =HYPERLINK(1)"
    assert data_row["owner"] == "'\n@x"
    assert data_row["team"] == "'  +1"
    assert data_row["model"] == "' -2"


def test_normalize_entry_infers_cloud_from_resource_id_and_account_ref() -> None:
    # 1. resource_id inference (Azure, AWS, GCP //googleapis.com/ and projects/)
    e_arm, err, warn = normalize_entry(
        {
            "name": "arm-bot",
            "resource_id": "/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.CognitiveServices/accounts/bot",
        }
    )
    assert err == []
    assert e_arm["cloud"] == "azure"
    assert warn == ["cloud inferred as azure from resource_id"]

    e_arn, err, warn = normalize_entry(
        {"name": "aws-bot", "resource_id": "arn:aws:bedrock:us-east-1:123456789012:agent/abc"}
    )
    assert err == []
    assert e_arn["cloud"] == "aws"
    assert warn == ["cloud inferred as aws from resource_id"]

    e_gcp_uri, err, warn = normalize_entry(
        {
            "name": "gcp-uri-bot",
            "resource_id": "//aiplatform.googleapis.com/projects/my-proj/locations/us-central1/endpoints/1",
        }
    )
    assert err == []
    assert e_gcp_uri["cloud"] == "gcp"
    assert warn == ["cloud inferred as gcp from resource_id"]

    e_gcp_proj, err, warn = normalize_entry(
        {"name": "gcp-proj-bot", "resource_id": "projects/my-proj/locations/us-central1/endpoints/2"}
    )
    assert err == []
    assert e_gcp_proj["cloud"] == "gcp"
    assert warn == ["cloud inferred as gcp from resource_id"]

    # 2. account_ref inference: GUID -> azure; bare 12-digit number -> NOT inferred
    e_guid, err, warn = normalize_entry(
        {"name": "guid-bot", "account_ref": "a1b2c3d4-0000-4000-8000-000000000001"}
    )
    assert err == []
    assert e_guid["cloud"] == "azure"
    assert warn == ["cloud inferred as azure from account_ref"]

    e_bare12, err, warn = normalize_entry({"name": "bare12-bot", "account_ref": "012345678901"})
    assert err == []
    assert e_bare12["cloud"] == ""
    assert warn == []

    # 3. Ambiguous account_ref values must NOT be inferred (11 digits, GCP-like project id)
    e_aws11, err, warn = normalize_entry({"name": "aws11-bot", "account_ref": "12345678901"})
    assert err == []
    assert e_aws11["cloud"] == ""
    assert warn == []

    e_gcp_ambig, err, warn = normalize_entry({"name": "gcp-ambig", "account_ref": "my-analytics-proj-01"})
    assert err == []
    assert e_gcp_ambig["cloud"] == ""
    assert warn == []

    # 4. Explicit cloud is NEVER overwritten
    e_explicit, err, warn = normalize_entry(
        {
            "name": "explicit-bot",
            "cloud": "aws",
            "account_ref": "a1b2c3d4-0000-4000-8000-000000000001",
            "resource_id": "/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.CognitiveServices/accounts/bot",
        }
    )
    assert err == []
    assert e_explicit["cloud"] == "aws"
    assert warn == []

    # Explicit non-cloud vendor in cloud column stays off-cloud (not overwritten)
    e_vendor, err, warn = normalize_entry(
        {
            "name": "vendor-bot",
            "cloud": "ChatGPT Enterprise",
            "account_ref": "a1b2c3d4-0000-4000-8000-000000000001",
        }
    )
    assert err == []
    assert e_vendor["cloud"] == ""
    assert e_vendor["platform"] == "ChatGPT Enterprise"
    assert warn == []


def test_cloud_inference_from_source_headers_and_never_bare_12_digits() -> None:
    # GCP header family (including 12-digit GCP project numbers!)
    e_pnum, err, warn = normalize_entry({"name": "vertex-bot", "project number": "123456789012"})
    assert err == []
    assert e_pnum["account_ref"] == "123456789012"
    assert e_pnum["cloud"] == "gcp"
    assert warn

    e_gproj, err, warn = normalize_entry({"name": "vertex-bot", "gcp project": "123456789012"})
    assert err == []
    assert e_gproj["account_ref"] == "123456789012"
    assert e_gproj["cloud"] == "gcp"
    assert warn

    # AWS header family
    e_aws_hdr, err, warn = normalize_entry({"name": "bedrock-bot", "AWS Account": "012345678901"})
    assert err == []
    assert e_aws_hdr["account_ref"] == "012345678901"
    assert e_aws_hdr["cloud"] == "aws"
    assert warn

    e_aws_id_hdr, err, warn = normalize_entry({"name": "bedrock-bot", "AWS Account ID": "123456789012"})
    assert err == []
    assert e_aws_id_hdr["cloud"] == "aws"
    assert warn

    # Azure header family (even with non-GUID subscription string)
    e_sub_hdr, err, warn = normalize_entry({"name": "aoai-bot", "Subscription ID": "sub-prod-01"})
    assert err == []
    assert e_sub_hdr["account_ref"] == "sub-prod-01"
    assert e_sub_hdr["cloud"] == "azure"
    assert warn

    # Generic header + bare 12-digit number -> NEVER inferred
    for generic_hdr in ("account_ref", "Account", "Account ID", "Project", "Project ID"):
        ent, err, warn = normalize_entry({"name": "bare-bot", generic_hdr: "123456789012"})
        assert err == []
        assert ent["account_ref"] == "123456789012"
        assert ent["cloud"] == "", f"{generic_hdr} must not infer cloud from bare 12-digit number"
        assert warn == []

    # CSV import preserves source header for cloud inference and skips blank cells
    csv_gcp = "Name,GCP Project\nvertex-1,123456789012\nChatGPT Enterprise,\n"
    res_gcp = parse_registry_import("csv", csv_gcp, filename="gcp.csv")
    assert res_gcp["rows"][0]["entry"]["cloud"] == "gcp"
    assert res_gcp["rows"][0]["warnings"]
    assert res_gcp["rows"][1]["entry"]["cloud"] == ""
    assert res_gcp["rows"][1]["warnings"] == []

    csv_aws = "Name,AWS Account\nbedrock-1,123456789012\n"
    res_aws = parse_registry_import("csv", csv_aws, filename="aws.csv")
    assert res_aws["rows"][0]["entry"]["cloud"] == "aws"

    csv_bare = "Name,Account ID\nmystery-1,123456789012\n"
    res_bare = parse_registry_import("csv", csv_bare, filename="bare.csv")
    assert res_bare["rows"][0]["entry"]["cloud"] == ""
    assert res_bare["rows"][0]["warnings"] == []



